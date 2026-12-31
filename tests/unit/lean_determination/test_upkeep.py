"""One test for each kind of change to the target, and what must happen to the earlier records.

``planned`` also saves the outcome of every plan as the next round, so the bundle's own rules check
the decisions that the planner kept or withdrew. It also asks ``plan_correspondences`` for its part.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import render
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, undecided
from appsec_review.lean.determination.bundle import RoundBundle
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ExternalAssumption, Precondition, Program
from appsec_review.lean.determination.identity import Dependency, OutsideSource, SourceLocation
from appsec_review.lean.determination.inventory import FunctionFingerprint, IncompleteUnit
from appsec_review.lean.determination.model import BoundaryBody, BoundaryFunction
from appsec_review.lean.determination.result import DeterminationResult, EarlierDecision, ProofPart
from appsec_review.lean.determination.reuse import check_basis
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.searching import DefinitionSearch, NameUse, ProgramSearch
from appsec_review.lean.determination.statement_check import checking_agents
from appsec_review.lean.determination.upkeep import UpkeepAction as A
from appsec_review.lean.determination.upkeep import UpkeepPlan, plan_correspondences, plan_upkeep
from appsec_review.lean.determination.vocabulary import DependencyKind as K
from appsec_review.lean.determination.vocabulary import ItemKind as I
from tests.unit.lean_determination.examples import (
    BUFFER,
    FUNCTIONS,
    MAIN,
    PATH,
    Target,
    agent,
    buffered,
    claim,
    closed,
    confirmed,
    ending,
    finished,
    follows,
    freeze,
    function,
    refuted,
    removed,
    searching,
    sha,
    throwing,
    tool,
)

READ, PARSE, SERVE = FUNCTIONS
PARSE_AGAIN = function("parse", 11, "parse again", ("read_u16",))
SERVE_ALONE = function("serve", 11, "serve alone", ("read_u16",))
ADD_AGAIN = replace(BUFFER[1], representation_sha256=sha("add again"))
IMAGE = OutsideSource("build image", sha("image"))


def decided(target: Target, *rows: Claim, previous: RoundBundle | None = None, make=refuted) -> RoundBundle:
    """A round that decides every claim. The first is about ``parse`` unless it names something else."""
    rows = rows or (claim(target),)
    stated = tuple(freeze(target, row, function_id=row.locations[0].function or "parse") for row in rows)
    results = tuple(make(target, row, proposition) for row, proposition in zip(rows, stated))
    return finished(target, rows, stated, tuple(follows(row, previous) for row in results) if previous else results,
                    previous)


def plan_for(previous: RoundBundle, target: Target) -> UpkeepPlan:
    return plan_upkeep(previous, replace(target.state, correspondences={}, facts={}))


def saved(plan: UpkeepPlan, previous: RoundBundle, target: Target, *done: DeterminationResult) -> RoundBundle:
    """The next round: what the plan settled, the results in ``done``, and a failed attempt at the rest."""
    made = {row.claim.id: row for row in done}
    results = []
    for row in plan.claims:
        this = row.followed.claim
        results.append(row.result or made.get(this.claim_id) or follows(
            undecided(this, V.UndecidedReason.TOOL_FAILURE, "The prover stopped."), previous))
    return finished(replace(target, kept=plan.correspondences), tuple(row.followed.claim for row in plan.claims), (),
                    tuple(results), previous)


def planned(previous: RoundBundle, target: Target) -> UpkeepPlan:
    plan = plan_for(previous, target)
    assert [row.followed.claim.claim_id for row in plan.claims] == [row.claim_id for row in previous.claims.claims]
    items, kept = plan_correspondences((*previous.correspondences, *previous.kept_correspondences),
                                       previous.inventory, replace(target.state, correspondences={}, facts={}))
    assert items == tuple(item for item in plan.items if item.kind is I.CORRESPONDENCE)
    assert tuple(kept[key] for key in sorted(kept)) == plan.correspondences
    saved(plan, previous, target)
    return plan


def actions(plan: UpkeepPlan) -> dict[tuple[I, str], A]:
    return {(row.kind, row.subject): row.action for row in plan.items}


def test_nothing_used_changed_carries_everything_over_with_the_reason() -> None:
    one = Target()
    first = decided(one)
    two = one.changed("two", function("unrelated", 31, "unrelated"))
    plan = planned(first, two)
    row = plan.claims[0]
    assert {item.action for item in plan.items} == {A.KEEP}
    assert (row.decision.action, row.outcome, row.reopened) == (A.KEEP, V.Outcome.REFUTED, ())
    assert row.statement and row.statement.kept
    assert row.result and row.result.basis is V.DecisionBasis.CARRIED_OVER
    assert "dependencies are unchanged" in row.decision.reason
    assert set(plan.correspondences) == set(first.correspondences) and plan.queue == ()


def test_a_program_that_newly_contains_the_code_reopens_what_relies_on_callers() -> None:
    one = Target()
    reader = SourceLocation(PATH, 4, None, None, "read_u16", sha("line"))
    first = decided(one, claim(one), claim(one, claim_id="reader", locations=(reader,)))
    client = Program("client", PATH, False, None)
    plan = planned(first, one.changed("two", programs=(*one.programs, client)))
    assert [row.decision.action for row in plan.claims] == [A.RECHECK, A.KEEP]
    assert [item.kind for item in plan.claims[0].decision.changes] == [K.CALLER_COVERAGE]


@pytest.mark.parametrize("now, changes", [
    ((("server", True), ("client", True)), []),
    ((("server", True), ("client", False)), [K.UNCAUGHT_EXCEPTIONS]),
    ((("server", True), ("client", None)), [K.UNCAUGHT_EXCEPTIONS]),
], ids=["still-ends", "now-caught", "no-longer-known"])
def test_a_handler_added_outside_the_contract_reopens_what_left_out_exceptions(now: Any, changes: list[K]) -> None:
    one = Target(**throwing(("server", True), ("client", True)))
    first = decided(one)
    main = replace(MAIN, representation_sha256=sha("main with a handler"))
    row = planned(first, one.changed("two", main, **throwing(*now))).claims[0]
    kinds = [item.kind for item in row.decision.changes]
    assert [kind for kind in kinds if kind is K.UNCAUGHT_EXCEPTIONS] == changes
    assert row.outcome is V.Outcome.UNDECIDED or not changes


def test_a_use_added_outside_the_contract_reopens_what_took_for_granted_that_there_is_none() -> None:
    def use(line: int, library: str | None = None) -> NameUse:
        return NameUse("set_recv_hook", "libtls.so.1" if library else "serve", None if library else PATH,
                       None if library else line, library)

    one = Target(**searching(("server", ())))
    first = decided(one)
    main = replace(MAIN, representation_sha256=sha("main that sets a hook"))
    rows = [planned(first, one.changed("two", main, **searching(("server", (found,))))).claims[0]
            for found in (use(0, sha("libtls")), use(205))]
    assert [(K.ASSUMPTION, "limit:libc/no-hook") in {(item.kind, item.subject) for item in row.decision.changes}
            for row in rows] == [False, True]
    assert rows[1].outcome is V.Outcome.UNDECIDED


def test_a_definition_added_outside_the_contract_reopens_what_took_for_granted_that_there_is_none() -> None:
    def settings(*found: NameUse) -> dict[str, Any]:
        base = searching(("server", ()))
        return {**base, "facts": (base["facts"][0], replace(base["facts"][1], not_used=(), not_defined=("recv_pool",))),
                "searches": (ProgramSearch("server", PATH, (), (), (), DefinitionSearch(("recv_pool",), found, ())),)}

    one = Target(**settings())
    first = decided(one)
    main = replace(MAIN, representation_sha256=sha("main of a program with a pool"))
    rows = [planned(first, one.changed("two", main, **settings(*found))).claims[0]
            for found in ((), (NameUse("recv_pool", "build/server", None, None, sha("server")),))]
    assert [(K.ASSUMPTION, "limit:libc/no-hook") in {(item.kind, item.subject) for item in row.decision.changes}
            for row in rows] == [False, True]
    assert rows[1].outcome is V.Outcome.UNDECIDED


@pytest.mark.parametrize("make", [refuted, confirmed], ids=["refuted", "confirmed"])
@pytest.mark.parametrize("changed, callee_model", [
    (PARSE_AGAIN, A.KEEP),
    (function("read_u16", 1, "read again"), A.REDO),
    (replace(PARSE, types_sha256=sha("other types")), A.KEEP),
    (replace(PARSE, representation_sha256=sha("body with another constant")), A.KEEP),
    (replace(PARSE, build_sha256=sha("other flags")), A.KEEP),
], ids=["function", "callee", "type", "macro", "flag"])
def test_changed_code_is_modeled_stated_and_decided_again(changed: FunctionFingerprint, callee_model: A, make) -> None:
    one = Target()
    first = decided(one, make=make)
    plan = planned(first, one.changed("two", changed))
    row = plan.claims[0]
    assert actions(plan) == {
        (I.MODEL, "parse"): A.REDO, (I.MODEL, "read_u16"): callee_model,
        (I.CORRESPONDENCE, "parse"): A.REDO, (I.CORRESPONDENCE, "read_u16"): callee_model,
        (I.ASSUMPTION, "caller-length"): A.KEEP}
    assert row.statement and row.statement.action is A.REDO
    assert row.decision.action is A.RECHECK and row.evidence == EarlierDecision.of(first.results[0], "round-one")
    assert (row.outcome, plan.queue) == (V.Outcome.UNDECIDED, (row,))


@pytest.mark.parametrize("caller", [function("serve_v2", 31, "another caller", ("parse",)),
                                    function("serve", 21, "serve again", ("parse",))], ids=["new", "changed"])
def test_caller_reopens_assumptions_about_calls_and_their_decisions(caller: FunctionFingerprint) -> None:
    one = Target()
    first = decided(one)
    plan = planned(first, one.changed("two", caller))
    assumption, row = plan.item(I.ASSUMPTION, "caller-length"), plan.claims[0]
    assert assumption and assumption.action is A.RECHECK
    assert [item.kind for item in assumption.changes] == [K.DIRECT_CALLERS]
    # The code itself did not change, so its models and their tests stay.
    assert {item.action for item in plan.items if item.kind is not I.ASSUMPTION} == {A.KEEP}
    # The old proof is run again once the assumption is supported, with no new search.
    assert (row.decision.action, row.reopened) == (A.RECHECK, ("caller-length",))
    assert row.evidence == EarlierDecision.of(first.results[0], "round-one")
    assert (row.outcome, plan.queue) == (V.Outcome.UNDECIDED, (row,))


@pytest.mark.parametrize("describes, changed, action", [
    (K.FUNCTION_CLOSURE, function("read_u16", 1, "read again"), A.REDO),
    (K.TRANSITIVE_CALLERS, function("serve", 21, "serve alone", ("read_u16",)), A.RECHECK),
    (K.PROGRAM, function("unrelated", 31, "unrelated"), A.RECHECK)], ids=["callee", "callers", "program"])
def test_changed_described_code_ends_the_check(describes: K, changed: FunctionFingerprint, action: A) -> None:
    one = Target(describes=describes)
    plan = planned(decided(one), one.changed("two", changed))
    item = plan.item(I.ASSUMPTION, "caller-length")
    assert item and item.action is A.RECHECK and item.reason.startswith("its earlier check no longer applies")
    assert (plan.claims[0].reopened, plan.claims[0].decision.action) == (("caller-length",), action)


def test_assumption_that_names_no_code_is_never_kept() -> None:
    one = Target(describes=None)
    plan = planned(decided(one), one.changed("two"))
    item = plan.item(I.ASSUMPTION, "caller-length")
    assert item and (item.action, plan.claims[0].decision.action) == (A.RECHECK, A.REDO)


def test_moved_or_renamed_function_is_followed_then_treated_as_changed() -> None:
    one = Target()
    first = decided(one)
    renamed = one.changed("two", function("parse_packet", 41, "parse", ("read_u16",)),
                          function("serve", 21, "serve", ("parse_packet",)), removed=("parse",),
                          scope=("parse_packet", "read_u16"))
    plan = planned(first, renamed)
    row = plan.claims[0]
    assert (row.followed.status, row.followed.functions) == (V.TraceStatus.MOVED, ("parse_packet",))
    assert row.followed.claim.locations[0].start_line == 44
    assert actions(plan)[I.MODEL, "parse"] is A.REDO and actions(plan)[I.CORRESPONDENCE, "parse"] is A.REDO
    assert (row.decision.action, row.outcome) == (A.REDO, V.Outcome.UNDECIDED)

    moved = one.changed("two", replace(PARSE, source_path="src/other.cpp"))
    row = planned(first, moved).claims[0]
    assert row.followed.claim.locations[0].path == "src/other.cpp"
    assert (row.decision.kept, row.outcome) == (False, V.Outcome.UNDECIDED)
    assert K.CLAIM in {item.kind for item in row.decision.changes}


def test_deleted_function_is_removed_and_searched_for_in_every_round() -> None:
    one = Target()
    bundle = first = decided(one)
    target = one
    for name in ("two", "three"):
        target = target.changed(name, SERVE_ALONE, removed=("parse",), scope=("serve", "read_u16"))
        plan = planned(bundle, target)
        row = plan.claims[0]
        assert (row.decision.action, row.outcome, plan.queue) == (A.REMOVED, V.Outcome.UNDECIDED, (row,))
        assert row.inventory == first.inventory.ref
        gone = follows(removed(target, bundle.claims.claims[0], one), bundle)
        bundle = saved(plan, bundle, target, gone)
        assert bundle.results[0].outcome is V.Outcome.CODE_REMOVED


@pytest.mark.parametrize("name", ["parse", "read_u16"])
def test_replacement_that_cannot_be_modeled_withdraws_the_decision(name: str) -> None:
    one = Target()
    first = decided(one)
    old = {row.linkage_name: row for row in FUNCTIONS}[name]
    # A function that calls something without a model has none either.
    two = one.changed("two", replace(old, representation_sha256=sha("asm")), not_modeled=frozenset({name, "parse"}))
    plan = planned(first, two)
    row = plan.claims[0]
    model = plan.item(I.MODEL, name)
    assert model and model.action is A.REDO and "cannot be modeled" in model.reason
    assert (row.decision.action, row.outcome, row.evidence) == (A.REDO, V.Outcome.UNDECIDED, None)
    assert row.result and row.result.undecided_reason is V.UndecidedReason.FUNCTION_NOT_MODELED
    assert row.result.basis is V.DecisionBasis.WITHDRAWN


@pytest.mark.parametrize("callee, usable", [(READ, True), (function("read_u16", 1, "read again"), False)],
                         ids=["everything_equal", "callee_changed_meanwhile"])
def test_restored_code_uses_old_evidence_only_if_equal_and_run_again(callee: FunctionFingerprint, usable: bool) -> None:
    one = Target()
    first = decided(one)
    two = one.changed("two", replace(SERVE_ALONE, callees=()), removed=("parse", "read_u16"), scope=("serve",))
    second = saved(plan_for(first, two), first, two, follows(removed(two, first.claims.claims[0], one), first))
    assert second.results[0].outcome is V.Outcome.CODE_REMOVED
    three = one.changed("three", callee)
    plan = planned(second, three)
    row = plan.claims[0]
    assert (row.outcome, plan.queue) == (V.Outcome.UNDECIDED, (row,))
    if not usable:
        assert (row.decision.action, row.evidence) == (A.REDO, None)
        return
    old = EarlierDecision.of(first.results[0], "round-one")
    assert (row.decision.action, row.evidence, row.decision.changes) == (A.RECHECK, old, ())
    assert set(plan.correspondences) == set(first.correspondences)
    again = refuted(replace(three, kept=plan.correspondences), row.followed.claim, first.propositions[0])
    third = saved(plan, second, three, follows(again, second, row.evidence))
    assert third.results[0].basis is V.DecisionBasis.RECHECKED


UNFINISHED = (IncompleteUnit("src/other.cpp", "a header is missing"),)


@pytest.mark.parametrize("before, after", [((), UNFINISHED), (UNFINISHED, ())], ids=["now", "earlier"])
def test_code_that_did_not_compile_makes_everything_unknown(before: tuple[IncompleteUnit, ...],
                                                            after: tuple[IncompleteUnit, ...]) -> None:
    one = Target(incomplete=before, describes=K.FUNCTION_CLOSURE)
    plan = planned(decided(one), one.changed("two", incomplete=after))
    row = plan.claims[0]
    assert plan.items and not any(item.kept for item in plan.items) and plan.correspondences == ()
    assert all(V.DependencyChangeKind.UNKNOWN in {change.change for change in item.changes} for item in plan.items)
    assert not row.decision.kept and row.statement and not row.statement.kept
    assert (row.outcome, plan.queue) == (V.Outcome.UNDECIDED, (row,))


def test_missing_function_is_not_removed_while_part_of_the_target_did_not_compile() -> None:
    one = Target()
    two = one.changed("two", SERVE_ALONE, removed=("parse",), scope=("serve", "read_u16"), incomplete=UNFINISHED)
    plan = planned(decided(one), two)
    row = plan.claims[0]
    assert (row.decision.action, actions(plan)[I.MODEL, "parse"]) == (A.UNTRACEABLE, A.UNTRACEABLE)
    assert row.result and row.result.undecided_reason is V.UndecidedReason.CODE_NOT_TRACEABLE


def test_function_that_now_comes_from_outside_the_target_is_unknown() -> None:
    one = Target()
    first = decided(one)
    two = one.changed("two", replace(PARSE, outside=IMAGE), scope=("serve", "read_u16"))
    plan = planned(first, two)
    row = plan.claims[0]
    assert (row.decision.action, row.outcome) == (A.UNTRACEABLE, V.Outcome.UNDECIDED)
    assert row.result and row.result.undecided_reason is V.UndecidedReason.CODE_NOT_TRACEABLE
    assert row.result.basis is V.DecisionBasis.WITHDRAWN
    assert {actions(plan)[kind, "parse"] for kind in (I.MODEL, I.CORRESPONDENCE)} == {A.UNTRACEABLE}
    # It is looked for again, from the inventory that last had it as target code.
    second = saved(plan, first, two)
    row = planned(second, one.changed("three")).claims[0]
    assert (row.inventory, row.followed.status) == (first.inventory.ref, V.TraceStatus.PRESENT)
    assert (row.decision.action, row.evidence, row.outcome) == (A.REDO, None, V.Outcome.UNDECIDED)


def test_callee_that_now_comes_from_outside_the_target_keeps_nothing_that_uses_it() -> None:
    """Its code, and so every digest, is the same as before."""
    one = Target(scope=("parse",))
    plan = planned(decided(one), one.changed("two", replace(READ, outside=IMAGE)))
    row = plan.claims[0]
    assert actions(plan)[I.MODEL, "read_u16"] is A.UNTRACEABLE
    assert not actions(plan)[I.MODEL, "parse"] is A.KEEP and not actions(plan)[I.CORRESPONDENCE, "parse"] is A.KEEP
    assert (row.decision.kept, row.outcome, plan.queue) == (False, V.Outcome.UNDECIDED, (row,))


def test_caller_that_now_comes_from_outside_the_target_reopens_assumptions_about_calls() -> None:
    one = Target()
    plan = planned(decided(one), one.changed("two", replace(SERVE, outside=IMAGE)))
    item, row = plan.item(I.ASSUMPTION, "caller-length"), plan.claims[0]
    assert item and item.action is A.RECHECK
    assert (row.decision.action, row.reopened, row.outcome) == (
        A.RECHECK, ("caller-length",), V.Outcome.UNDECIDED)


def test_changed_contract_or_lost_proof_leaves_no_evidence_to_run_again() -> None:
    one = Target()
    first, state = decided(one), replace(one.changed("two").state, correspondences={})
    entry, *rest = state.contract.functions
    needs = tuple(replace(item, lean_expr="n.toNat ? 1") for item in entry.preconditions)
    contract = replace(state.contract, functions=(replace(entry, preconditions=needs), *rest))
    row = plan_upkeep(first, replace(
        state, contract=contract, manifest=replace(state.manifest, contract=contract.ref))).claims[0]
    assert K.CONTRACT_FUNCTION in {item.kind for item in row.decision.changes}
    assert (row.decision.action, row.reopened, row.evidence) == (A.REDO, (), None)

    row = plan_for(replace(first, sources={}), one.changed("two", checker=tool("checker", "2"))).claims[0]
    assert [item.kind for item in row.decision.changes] == [K.CHECKER]
    assert (row.decision.action, row.evidence) == (A.REDO, None)


def test_a_proof_is_run_again_only_if_every_module_of_it_was_kept() -> None:
    def two_modules(*made: Any) -> DeterminationResult:
        done = refuted(*made)
        assert done.proof is not None
        return replace(done, proof=replace(done.proof, modules=(ProofPart("Proof.Help", sha("help")),
                                                                *done.proof.modules)))

    one = Target()
    first, again = decided(one, make=two_modules), one.changed("two", checker=tool("checker", "2"))
    for kept, action in (({sha("help"): b"help"}, A.RECHECK), ({}, A.REDO), ({sha("other"): b"other"}, A.REDO)):
        row = plan_for(replace(first, sources={**first.sources, **kept}), again).claims[0]
        assert (row.decision.action, row.evidence is not None) == (action, action is A.RECHECK)


def test_a_decision_that_is_kept_keeps_the_same_proof_modules() -> None:
    one = Target()
    first = decided(one)
    kept = plan_for(first, one.changed("two")).claims[0].result
    assert kept is not None and kept.proof is not None
    assert check_basis(kept, first.results[0], first.results[0]) == ()
    for modules in ((ProofPart("Proof", sha("swapped")),), (ProofPart("Proof.Help", sha("help")), *kept.proof.modules)):
        swapped = replace(kept, proof=replace(kept.proof, modules=modules))
        assert "a different proof was used, so the decision was redone" in check_basis(
            swapped, first.results[0], first.results[0])


@pytest.mark.parametrize("library", [sha("newer lemmas"), None], ids=["newer", "not-given"])
def test_a_proof_with_an_older_lemma_library_is_run_again(library: str | None) -> None:
    one = Target(library=sha("lemmas"))
    first = decided(one)
    assert planned(first, one.changed("two")).claims[0].decision.action is A.KEEP
    row = planned(first, one.changed("two", library=library)).claims[0]
    assert (row.decision.action, row.outcome) == (A.RECHECK, V.Outcome.UNDECIDED) and row.evidence is not None
    assert "lemma library that is not the current one" in row.decision.reason

    about = buffered(library=sha("lemmas"))
    earlier = decided(about)
    assert set(fact_actions(planned(earlier, about.changed("two"))).values()) == {A.KEEP}
    plan = planned(earlier, about.changed("two", library=library))
    assert set(fact_actions(plan).values()) == {A.RECHECK} and plan.facts == ()


def generated(text: str = "std::cout is not modeled.", digest: str = "library") -> ExternalAssumption:
    return ExternalAssumption(
        "library:cout", V.AssumptionKind.LIBRARY_BEHAVIOR, text, V.Guarantor.LIBRARY, "libstdc++",
        V.FormalRole.AMBIENT, None, V.AuthorKind.DETERMINISTIC, (), (Dependency(K.LIBRARY, "cout", sha(digest)),))


NEW_TRANSLATOR = {"translator": tool("translator", "2")}


def test_an_edited_translator_with_the_same_output_keeps_every_decision() -> None:
    one = Target(generated=(("read_u16", generated()),))
    first = decided(one)
    plan = planned(first, one.changed("two", **NEW_TRANSLATOR))
    row = plan.claims[0]
    assert (row.decision.action, row.outcome) == (A.KEEP, V.Outcome.REFUTED)
    assert row.result and row.result.basis is V.DecisionBasis.CARRIED_OVER
    assert actions(plan)[I.MODEL, "parse"] is not A.KEEP


@pytest.mark.parametrize("settings", [
    {"rewritten": ("read_u16",)},
    {"not_modeled": frozenset({"read_u16", "parse"})},
    {"generated": (("read_u16", generated("std::cout is modeled as doing nothing.")),)},
    {"generated": (("read_u16", generated()), ("parse", replace(generated(), assumption_id="library:cerr")))},
    {"generated": (("read_u16", generated(digest="newer library")),)},
    {"support": tool("support", "2")},
], ids=["model", "not-modeled", "assumption-text", "new-assumption", "library", "support-library"])
def test_an_edited_translator_with_other_output_reopens_the_decision(settings: dict[str, Any]) -> None:
    one = Target(generated=(("read_u16", generated()),))
    first = decided(one)
    row = planned(first, one.changed("two", **NEW_TRANSLATOR, **settings)).claims[0]
    assert (row.decision.kept, row.outcome) == (False, V.Outcome.UNDECIDED)


def test_another_compiled_version_at_the_claimed_place_reopens_the_decision() -> None:
    one = Target()
    first = decided(one)
    second = function("parse_int", 11, "parse for int", qualified_name="parse")
    row = planned(first, one.changed("two", second, **NEW_TRANSLATOR)).claims[0]
    assert (row.decision.kept, row.outcome) == (False, V.Outcome.UNDECIDED)


def test_a_comparison_that_did_not_finish_is_done_again_though_nothing_changed() -> None:
    one = Target()
    row, record = claim(one), one.state.correspondences["parse"]
    stopped = replace(record, level=V.CorrespondenceLevel.NONE, reason="The time limit was reached.",
                      unfinished=True, native_build=None, tested=None)
    lasting = replace(stopped, reason="It calls code that only an assumption describes.", unfinished=False)
    for kept, action in ((closed(stopped), A.REDO), (closed(lasting), A.KEEP)):
        partial = replace(one, kept=(kept,))
        first = finished(partial, (row,), (), (undecided(row, V.UndecidedReason.CORRESPONDENCE_MISSING, "None."),))
        assert actions(plan_for(first, one.changed("two")))[I.CORRESPONDENCE, "parse"] is action
    for wrong in (replace(record, unfinished=True), replace(stopped, tested=record.tested)):
        with pytest.raises(ValueError):
            closed(wrong)


@pytest.mark.parametrize("change, compared_again", [
    ({"functions": (function("on_packet", 61, "changed"),)}, {"parse"}),
    ({"boundary": (BoundaryFunction.of("outside", V.BoundarySource.CONTRACT, (), (
        BoundaryBody("outside", PATH, None, True, (), ()),), ()),)}, {"parse", "read_u16"}),
], ids=["named by the contract", "one more without a model"])
def test_other_callbacks_mean_a_new_comparison_with_the_same_model(
        change: dict[str, Any], compared_again: set[str]) -> None:
    """A pointer in the inputs can lead to another function now, so the decision waits for the comparison."""
    hook = Precondition("hook", "p is on_packet", 'is_function(p, "on_packet")', ("caller-length",))
    one = Target(functions=(*FUNCTIONS, function("on_packet", 61, "on")), on_entry=(hook,))
    first = decided(one)
    plan = planned(first, one.changed("two", *change.get("functions", ()), boundary=change.get("boundary", ())))
    assert {name: action for (kind, name), action in actions(plan).items() if kind is I.MODEL} == {
        "parse": A.KEEP, "read_u16": A.KEEP}
    again = {item.subject: item for item in plan.items if item.kind is I.CORRESPONDENCE and not item.kept}
    assert set(again) == compared_again and {item.action for item in again.values()} == {A.RECHECK}
    assert {row.kind for item in again.values() for row in item.changes} == {K.CALLBACKS}
    assert plan.claims[0].decision.action is A.RECHECK and plan.claims[0].result is None


def test_code_moved_into_a_new_function_cannot_be_traced() -> None:
    """``parse`` still exists, but the claimed code may now be in ``parse_body``."""
    one = Target()
    two = one.changed("two", function("parse", 11, "checks first", ("parse_body",)),
                      function("parse_body", 31, "parse", ("read_u16",)))
    row = planned(decided(one), two).claims[0]
    assert (row.decision.action, row.outcome) == (A.UNTRACEABLE, V.Outcome.UNDECIDED)
    assert "parse_body" in row.decision.reason
    assert row.result and RoundItem.for_decision(row.result).disposition is V.Disposition.UNTRACEABLE


def test_only_the_claims_a_change_reaches_are_decided_again() -> None:
    one = Target()
    reader = claim(one, claim_id="V-2", source_finding_id="V-2", title="Read past the end",
                   locations=(SourceLocation(PATH, 4, None, None, "read_u16", sha("other line")),))
    first = decided(one, claim(one), reader)
    plan = planned(first, one.changed("two", PARSE_AGAIN))
    changed, kept = plan.claim("V-1"), plan.claim("V-2")
    assert changed and kept and (changed.decision.action, kept.decision.action) == (A.RECHECK, A.KEEP)
    assert plan.queue == (changed,)


def test_undecided_claim_is_kept_while_nothing_changes_and_never_regains_its_old_answer() -> None:
    one = Target()
    first = decided(one)
    two = one.changed("two", PARSE_AGAIN)
    this = plan_for(first, two).claims[0].followed.claim
    proposition = freeze(two, this)
    result = replace(refuted(two, this, proposition), outcome=V.Outcome.UNDECIDED, satisfiability=None, proof=None,
                     sensitivity=None, undecided_reason=V.UndecidedReason.NO_PROOF_OR_COUNTEREXAMPLE)
    second = finished(two, (this,), (proposition,), (follows(result, first),), first)
    row = planned(second, two.changed("three")).claims[0]
    assert (row.decision.action, row.outcome) == (A.KEEP, V.Outcome.UNDECIDED)


def test_claim_that_was_never_matched_to_code_stays_undecided() -> None:
    one = Target()
    lost = claim(one, locations=(SourceLocation("src/missing.cpp", 5),))
    result = undecided(lost, V.UndecidedReason.FUNCTION_NOT_IN_SCOPE, "Nothing is compiled there.")
    first = finished(one, (lost,), (), (result,))
    row = planned(first, one.changed("two")).claims[0]
    assert (row.decision.action, row.outcome, row.inventory) == (A.UNTRACEABLE, V.Outcome.UNDECIDED, None)


def test_inputs_that_do_not_belong_together_are_refused() -> None:
    one = Target()
    first, two = decided(one), one.changed("two", SERVE_ALONE)
    current = replace(two.state, correspondences={})
    stale = replace(current.contract, assumptions=one.contract.assumptions)
    for state, message in (
            (two.state, "must not be supplied"),
            (replace(current, graph=one.graph), "different inventory"),
            (replace(current, contract=one.contract), "different contract"),
            (replace(current, contract=stale, manifest=replace(current.manifest, contract=stale.ref)),
             "caller-length was not moved to the current code")):
        with pytest.raises(ValueError, match=message):
            plan_upkeep(first, state)
    for state, message in ((two.state, "must not be supplied"),
                           (replace(current, graph=one.graph), "different inventory")):
        with pytest.raises(ValueError, match=message):
            plan_correspondences(first.correspondences, first.inventory, state)
    elsewhere = replace(first.inventory, snapshot=replace(first.inventory.snapshot, target="another-target"))
    with pytest.raises(ValueError, match="different target"):
        plan_correspondences(first.correspondences, elsewhere, current)


def test_a_decision_is_not_kept_once_its_statement_is_refused_or_its_checker_replaced() -> None:
    one = Target()
    first, two = decided(one), one.changed("two")
    state = replace(two.state, correspondences={})
    checker = first.statement_checks[0].checker
    assert plan_upkeep(first, state, statement_checkers=checking_agents(checker)).queue == ()

    newer = agent("statement-checker", "model-c")
    no = one.checks(claim(one), first.propositions[0], V.CheckAnswer.NO, checker=newer)[:1]
    refused = replace(first, statement_checks=(*first.statement_checks, *no))
    for plan, changed in ((plan_upkeep(refused, state), ["statement"]),
                          (plan_upkeep(first, state, statement_checkers=checking_agents(newer)),
                           ["assumption:caller-length", "assumption_kind:caller-length", "statement"])):
        row = plan.claims[0]
        assert row.outcome is V.Outcome.UNDECIDED and plan.queue == (row,)
        assert sorted((item.kind, item.subject) for item in row.decision.changes) == [
            (K.STATEMENT_CHECK, name) for name in changed]


def test_a_statement_that_would_be_written_differently_now_is_frozen_again(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing in the target changed, but the program that writes the Lean text did."""
    one = Target()
    first, two = decided(one), one.changed("two", function("unrelated", 31, "unrelated"))
    old, (row,) = first.results[0], first.claims.claims
    carried = replace(old, contract=two.contract.ref, model=two.manifest.ref, snapshot=two.manifest.snapshot)
    written = render.render_statement

    def otherwise(*questions: render.Question) -> render.LeanStatement:
        text = written(*questions)
        return replace(text, source=f"{text.source}\n")

    def refused() -> bool:
        problems = check_determination(carried, row, first.propositions[0], two.state)
        return any("not what its property" in item for item in problems)

    assert not refused()
    monkeypatch.setattr(render, "render_statement", otherwise)
    assert refused()
    claimed = planned(first, two).claims[0]
    assert claimed.statement and claimed.statement.action is A.REDO
    assert claimed.outcome is V.Outcome.UNDECIDED and claimed.decision.action is A.RECHECK
    assert "not what its property" in claimed.decision.reason


def test_a_refutation_is_not_kept_once_its_never_returns_is_no_longer_confirmed() -> None:
    """The code is the same, but the job now reads it better than when the decision was made."""
    one = Target(**ending())
    first = decided(one)
    assert planned(first, one.changed("two")).claims[0].decision.action is A.KEEP
    for reason in (V.ReturnKind.RETURNS, V.ReturnKind.UNKNOWN):
        row = planned(first, one.changed("three", boundary=ending(reason)["boundary"])).claims[0]
        assert row.decision.action is not A.KEEP and row.result is None


def test_a_claim_waiting_to_be_checked_again_says_so_and_stays_in_the_queue() -> None:
    one = Target()
    first, two = decided(one), one.changed("two", PARSE_AGAIN)
    plan = plan_for(first, two)
    waiting = undecided(plan.queue[0].followed.claim, V.UndecidedReason.WAITING_FOR_RECHECK, "The code changed.")
    with pytest.raises(ValueError, match="never decided"):
        closed(waiting)
    second = saved(plan, first, two, follows(waiting, first))
    assert second.results[0].basis is V.DecisionBasis.WITHDRAWN
    row = planned(second, two.changed("three")).claims[0]
    assert (row.outcome, row.result) == (V.Outcome.UNDECIDED, None)


def fact_actions(plan: UpkeepPlan) -> dict[str, A]:
    return {row.subject.removeprefix("fact:buffer-count:"): row.action for row in plan.items if row.kind is I.FACT}


def test_proofs_of_a_fact_stay_when_only_the_question_about_the_fact_has_to_be_asked_again() -> None:
    """Any new code could write to the object, so that question covers the whole program."""
    one = buffered()
    first = decided(one)
    plan = planned(first, one.changed("two", function("unrelated", 71, "unrelated")))
    assert {(row.kind, row.subject) for row in plan.items if row.action is not A.KEEP} == {
        (I.ASSUMPTION, "buffer-count")}
    assert {row.ref for row in plan.facts} == {row.ref for row in first.fact_proofs}
    row = plan.claims[0]
    assert (row.decision.action, row.reopened) == (A.RECHECK, ("buffer-count",))
    assert {item.subject for item in row.decision.changes} == {"buffer-count", "assumption:buffer-count"}


def test_a_changed_function_that_keeps_a_fact_gets_its_old_proof_tried_again() -> None:
    one = buffered()
    plan = planned(decided(one), one.changed("two", ADD_AGAIN))
    assert fact_actions(plan) == {"buffer_new": A.KEEP, "buffer_add": A.RECHECK, "parse": A.KEEP}
    # The claimed code is unchanged, and the refutation still has to wait for the fact.
    row = plan.claims[0]
    assert row.statement and row.statement.kept
    assert (row.outcome, row.decision.action) == (V.Outcome.UNDECIDED, A.RECHECK)


def test_a_new_member_function_reopens_the_fact_and_its_refutations() -> None:
    one = buffered()
    first = decided(one)
    plan = plan_for(first, one.changed("two", function("buffer_size", 71, "size", qualified_name="net::Buffer::size")))
    assert plan.claims[0].outcome is V.Outcome.UNDECIDED


def test_a_fact_the_contract_drops_is_removed() -> None:
    one = buffered()
    plan = plan_for(decided(one), replace(one, name="two", facts=(), on_entry=()))
    assert set(fact_actions(plan).values()) == {A.REMOVED} and plan.facts == ()


@pytest.mark.parametrize("change, action", [
    ({}, A.KEEP), ({"unfinished": True}, A.REDO), ({"settings_sha256": sha("a longer search")}, A.REDO)],
    ids=["same-search", "broke-off", "other-settings"])
def test_a_failed_search_for_a_fact_is_repeated_only_for_a_reason(change: dict[str, Any], action: A) -> None:
    one = buffered()
    first = decided(one, make=confirmed)
    failed = tuple(replace(row, proof=None, satisfiability=None, detail="No proof found.", **change)
                   for row in first.fact_proofs)
    plan = plan_for(replace(first, fact_proofs=failed), one)
    assert set(fact_actions(plan).values()) == {action}
