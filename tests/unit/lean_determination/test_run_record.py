"""A saved run has every claim in exactly one place, and says how each got there."""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.interchange import GapCode, ProducerStatus
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.bundle import load_bundle, save_bundle
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.identity import Cost, SourceLocation
from appsec_review.lean.determination.inventory import IncompleteUnit
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.run_record import (
    ContractWithoutRound,
    GapCount,
    JobState,
    RunRecord,
    check_run,
    load_run,
    previous_parts,
    save_run,
)
from appsec_review.lean.determination.tracing import follow_claim

from .examples import PATH, ROOT, Target, claim, confirmed, freeze, refuted, removed, sha, shared
from .runs import DONE, Decided, Run, after, make_run, no_contract

ONE = Target()
SERVE = replace(ONE, component="serving", scope=("serve", "parse", "read_u16"), called=("serve",))
FIRST = claim(ONE)
SECOND = claim(ONE, claim_id="V-2", locations=(SourceLocation(PATH, 24, None, None, "serve", sha("line")),))
SCRIPT = claim(ONE, claim_id="V-3", locations=(SourceLocation("deploy/run.py", 3, None, None, None, sha("script")),))
ALL = (FIRST, SECOND, SCRIPT)


def open_question(target: Target, row: Claim, reason: V.UndecidedReason = V.UndecidedReason.CORRESPONDENCE_MISSING,
                  ) -> DeterminationResult:
    return undecided(row, reason, "No comparison ran.", contract=target.contract.ref)


def two_contracts() -> Run:
    statement = freeze(ONE, FIRST)
    return make_run(ONE, ALL, (Decided(ONE, (confirmed(ONE, FIRST, statement),), (statement,)),
                               Decided(SERVE, (open_question(SERVE, SECOND),))), (no_contract(SCRIPT),))


def later(target: Target, *rows: Claim) -> tuple[Claim, ...]:
    """The claims as a later round has them when nothing about their code changed."""
    return tuple(replace(row, snapshot=target.snapshot).with_gaps() for row in rows)


TWO = ONE.changed("two")
SERVE_TWO = replace(TWO, component=SERVE.component, scope=SERVE.scope, called=SERVE.called)


def test_a_saved_run_is_read_back_unchanged(tmp_path: Path) -> None:
    run = two_contracts()
    assert run.problems() == () and run.saved.record.complete
    ref = save_run(tmp_path / "run", run.saved, run.bundles)
    for row in run.bundles:
        save_bundle(tmp_path / row.contract_id, row)
    read = load_run(tmp_path / "run", ref.sha256)
    listed = {row.contract.id: row.sha256 for row in read.record.rounds}
    bundles = tuple(load_bundle(tmp_path / name, digest) for name, digest in listed.items())
    assert read == run.saved
    assert [row.contract_id for row in previous_parts(read, bundles)] == ["packet", "serving", None]
    assert [len(row.claims.claims) for row in (*bundles, read.uncovered)] == [1, 1, 1]
    assert {row.claims.whole for row in (*bundles, read.uncovered)} == {read.claims.ref}


def test_a_changed_or_missing_file_is_refused(tmp_path: Path) -> None:
    run = two_contracts()
    ref = save_run(tmp_path / "run", run.saved, run.bundles)
    with pytest.raises(ValueError):
        load_run(tmp_path / "run", sha("another"))
    file = next((tmp_path / "run" / "documents").iterdir())
    file.unlink()
    with pytest.raises((ValueError, OSError)):
        load_run(tmp_path / "run", ref.sha256)


def test_every_claim_is_in_exactly_one_part() -> None:
    run = two_contracts()
    packet, serving = run.bundles
    whole = run.saved.claims
    twice = replace(serving, claims=whole.part("both", ["V-1", "V-2"]))
    assert "claim V-1 is in 2 parts of the run" in check_run(run.saved, (packet, twice))
    lost = replace(serving, claims=whole.part("none", []))
    assert "claim V-2 is in 0 parts of the run" in check_run(run.saved, (packet, lost))
    assert "the round of contract serving is missing" in check_run(run.saved, (packet,))
    with pytest.raises(ValueError, match="only some claims"):
        previous_parts(None, run.bundles)


def test_a_part_has_the_claims_of_the_run_unchanged() -> None:
    run = two_contracts()
    packet, serving = run.bundles
    row, = serving.claims.claims
    other = replace(serving, claims=replace(serving.claims, claims=(replace(row, title="Another title"),)))
    assert "serving: claim V-2 differs from the claim of the run" in check_run(run.saved, (packet, other))
    foreign = replace(serving, claims=replace(serving.claims, part_of=run.saved.uncovered.claims.ref))
    assert "serving: the claims are not part of the claims of the run" in check_run(run.saved, (packet, foreign))


def test_the_rounds_of_a_run_are_about_one_snapshot_and_one_inventory_for_each_build() -> None:
    run = two_contracts()
    packet, serving = run.bundles
    moved = replace(serving, inventory=TWO.graph.inventory)
    assert "a round is about another snapshot" in check_run(run.saved, (packet, moved))
    raw = run.saved.record.to_dict()
    raw["rounds"][1]["inventory"]["sha256"] = sha("another inventory")
    with pytest.raises(ValueError, match="different inventories of build profile release"):
        RunRecord.from_mapping(raw)


@pytest.mark.parametrize("change", [
    pytest.param(lambda run: confirmed(ONE, SCRIPT, freeze(ONE, SCRIPT)), id="confirmed"),
    pytest.param(lambda run: open_question(ONE, SCRIPT), id="names-a-saved-contract"),
])
def test_an_uncovered_claim_is_never_decided(change: Callable[[Run], DeterminationResult]) -> None:
    run = two_contracts()
    row = change(run)
    part = replace(run.saved.uncovered, results=(row,), items=(RoundItem.for_decision(row),))
    saved = replace(run.saved, uncovered=part, record=replace(run.saved.record, uncovered=part.index))
    problems = check_run(saved, run.bundles)
    assert any("V-3" in row and ("no saved round has it" in row or "was not saved" in row) for row in problems)


def test_a_contract_without_a_model_leaves_its_claims_uncovered() -> None:
    """The failure is the reason for each of them, and the run does not look complete."""
    failed = undecided(SECOND, V.UndecidedReason.TOOL_FAILURE, "No model was made.", contract=SERVE.contract.ref)
    run = make_run(ONE, ALL, (Decided(ONE, (open_question(ONE, FIRST),)),), (failed, no_contract(SCRIPT)),
                   without=(ContractWithoutRound(SERVE.contract.ref, "Its source did not compile."),))
    assert run.problems() == () and not run.saved.record.complete
    assert {row.claim.id for row in run.saved.uncovered.results} == {"V-2", "V-3"}


@pytest.mark.parametrize("state", [
    JobState("job_lean_correspondence", ProducerStatus.FAILED, (), (), Cost()),
    JobState("job_lean_correspondence", None, (), (), Cost()),
    JobState("job_lean_correspondence", ProducerStatus.SUCCEEDED, (GapCount(GapCode.PRODUCER_REPORTED_GAP, 2),), (), Cost()),
], ids=["failed", "not-run", "gap"])
def test_an_unfinished_job_makes_the_run_incomplete(state: JobState) -> None:
    run = make_run(ONE, (FIRST,), (Decided(ONE, (open_question(ONE, FIRST),)),), jobs=(DONE, state))
    assert run.problems() == () and not run.saved.record.complete
    claimed = replace(run.saved, record=replace(run.saved.record, complete=True))
    assert "the record does not say correctly whether the run is complete" in check_run(claimed, run.bundles)


def unread(count: int) -> tuple[IncompleteUnit, ...]:
    return tuple(IncompleteUnit(f"src/{index}.cpp", "no such header") for index in range(count))


@pytest.mark.parametrize(("missing", "broken"), [(0, False), (2, False), (3, True), (4, True)])
def test_a_run_says_when_most_of_a_build_could_not_be_read(missing: int, broken: bool) -> None:
    target = replace(ONE, files=4, incomplete=unread(missing))
    run = make_run(target, (FIRST,), (Decided(target, (open_question(target, FIRST),)),))
    [build] = run.saved.record.builds
    assert run.problems() == ()
    assert (build.files, build.unread_files, build.mostly_unread) == (4, missing, broken)
    assert run.saved.record.complete is not broken
    hidden = replace(run.saved, record=replace(run.saved.record, builds=(), complete=True))
    assert "the record miscounts the files of a build" in check_run(hidden, run.bundles)


def test_a_record_from_before_files_were_counted_stays_valid() -> None:
    run = make_run(ONE, (FIRST,), (Decided(ONE, (open_question(ONE, FIRST),)),))
    assert run.problems() == () and "builds" not in run.saved.record.to_dict()
    assert "unit_count" not in ONE.graph.inventory.to_dict()


def test_a_tool_failure_in_a_result_makes_the_run_incomplete() -> None:
    run = make_run(ONE, (FIRST,), (Decided(ONE, (open_question(ONE, FIRST, V.UndecidedReason.TOOL_FAILURE),)),))
    assert run.problems() == () and not run.saved.record.complete


def test_what_a_result_takes_from_another_contract_is_in_that_contracts_round() -> None:
    target = shared()
    row, other = claim(target), claim(target, claim_id="V-2")
    statement = freeze(target, row)
    run = make_run(target, (row, other), (Decided(target, (refuted(target, row, statement),), (statement,)),
                                          Decided(target.beside[0], (open_question(target.beside[0], other),))))
    missing = [text for text in run.problems() if "which contract buffers did not record" in text]
    assert missing and all(text.startswith("packet: result ") for text in missing)


def test_each_cost_is_counted_once() -> None:
    first = replace(open_question(ONE, FIRST), cost=Cost(wall_ms=100))
    loose = replace(no_contract(SCRIPT), cost=Cost(wall_ms=20))
    run = make_run(ONE, (FIRST, SCRIPT), (Decided(ONE, (first,)),), (loose,))
    assert run.saved.record.cost == Cost(
        wall_ms=100 + 20 + DONE.shared_cost.wall_ms, cost_microusd=0)


def moved_run(first: Run, *, list_moves: bool = True) -> Run:
    """The claims change places: V-1 to the other contract, V-2 to none, V-3 into a contract."""
    rows = later(TWO, *ALL)
    return make_run(TWO, rows, (
        Decided(TWO, (after(open_question(TWO, rows[2]), first),)),
        Decided(SERVE_TWO, (after(open_question(SERVE_TWO, rows[0]), first),))),
        (after(no_contract(rows[1]), first),), first, list_moves=list_moves)


def test_a_claim_can_move_in_every_direction_and_keeps_its_history() -> None:
    first = two_contracts()
    run = moved_run(first)
    assert run.problems(first) == ()
    moves = {part.contract_id: {(move.claim_id, move.from_contract, move.to_contract) for move in part.moves}
             for part in run.parts}
    one, two, three = ("V-1", "packet", "serving"), ("V-2", "serving", None), ("V-3", None, "packet")
    assert moves == {"packet": {one, three}, "serving": {one, two}, None: {two, three}}
    assert {move.reason for part in run.parts for move in part.moves} == {V.MoveReason.COVERAGE_CHANGED}
    kept = next(row for row in run.bundle("serving").history if row.claim_id == "V-1")
    assert kept.decision == first.decision("V-1")
    assert [row.outcome for row in run.bundle("serving").kept_results] == [V.Outcome.CONFIRMED]


def test_an_unlisted_move_is_refused() -> None:
    with pytest.raises(ValueError, match="no move is listed"):
        moved_run(two_contracts(), list_moves=False)


def test_a_round_that_does_not_mention_moves_says_that_nothing_moved() -> None:
    first = two_contracts()
    run = moved_run(first)
    record = run.bundle("packet").record
    raw = record.to_dict()
    del raw["moves"]
    silent = type(record).from_mapping(raw)
    assert silent.moves == ()
    problems = check_run(run.saved, (replace(run.bundle("packet"), record=silent), run.bundle("serving")))
    assert "claim V-1 moved, but packet does not list it" in problems
    assert "claim V-3 moved, but packet does not list it" in problems


def test_earlier_evidence_cannot_be_used_after_a_move() -> None:
    first = two_contracts()
    rows = later(TWO, FIRST, SECOND, SCRIPT)
    result = after(open_question(SERVE_TWO, rows[0]), first)
    reused = replace(result, evidence_from=first.decision("V-1"))
    with pytest.raises(ValueError, match="earlier evidence cannot be used"):
        make_run(TWO, rows, (Decided(TWO), Decided(SERVE_TWO, (reused, after(open_question(SERVE_TWO, rows[1]), first)))),
                 (after(no_contract(rows[2]), first),), first)


@pytest.mark.parametrize(("contracts", "without", "reason"), [
    ((SERVE_TWO,), (), V.MoveReason.CONTRACT_REMOVED),
    ((SERVE_TWO,), (ContractWithoutRound(TWO.contract.ref, "No model."),), V.MoveReason.NO_MODEL),
], ids=["contract-gone", "no-model"])
def test_the_reason_for_a_move_names_what_happened_to_the_contract(
        contracts: tuple[Target, ...], without: tuple[ContractWithoutRound, ...], reason: V.MoveReason) -> None:
    first = two_contracts()
    rows = later(TWO, *ALL)
    run = make_run(TWO, rows, (Decided(SERVE_TWO, (after(open_question(SERVE_TWO, rows[1]), first),)),),
                   (after(no_contract(rows[0]), first), after(no_contract(rows[2]), first)), first, without=without)
    assert run.problems(first) == ()
    move, = run.saved.uncovered.moves
    assert (move.claim_id, move.from_contract, move.to_contract, move.reason) == ("V-1", "packet", None, reason)
    assert run.saved.uncovered.history[0].decision == first.decision("V-1")


def test_a_new_contract_takes_over_uncovered_claims() -> None:
    first = make_run(ONE, (SECOND, SCRIPT), (), (no_contract(SECOND), no_contract(SCRIPT)))
    rows = later(TWO, SECOND, SCRIPT)
    run = make_run(TWO, rows, (Decided(SERVE_TWO, (after(open_question(SERVE_TWO, rows[0]), first),)),),
                   (after(no_contract(rows[1]), first),), first)
    assert run.problems(first) == ()
    assert [row.reason for row in run.bundle("serving").moves] == [V.MoveReason.CONTRACT_ADDED]


def test_no_earlier_claim_is_dropped_when_its_contract_is_gone() -> None:
    first = two_contracts()
    rows = later(TWO, FIRST, SCRIPT)
    run = make_run(TWO, rows, (Decided(TWO, (after(open_question(TWO, rows[0]), first),)),),
                   (after(no_contract(rows[1]), first),), first)
    assert run.problems(first) == ("the earlier decision for claim V-2 of serving is followed 0 times",)


def test_a_claim_ends_with_a_recorded_reason_wherever_it_was() -> None:
    first = two_contracts()
    rows = later(TWO, FIRST, SCRIPT)
    last = first.decision("V-2").result
    end = RoundItem.for_ended_claim(first.part("serving").results[0], V.ClaimEndReason.WITHDRAWN_BY_SOURCE,
                                    "The list withdrew it.")
    assert end.previous == last
    run = make_run(TWO, rows, (Decided(TWO, (after(open_question(TWO, rows[0]), first),)),),
                   (after(no_contract(rows[1]), first),), first, ended=(end,))
    assert run.problems(first) == ()


def test_a_claim_that_moved_cannot_also_be_ended() -> None:
    first = two_contracts()
    rows = later(TWO, *ALL)
    end = RoundItem.for_ended_claim(first.part("serving").results[0], V.ClaimEndReason.WITHDRAWN_BY_SOURCE,
                                    "The list withdrew it.")
    with pytest.raises(ValueError, match="V-2"):
        make_run(TWO, rows, (Decided(TWO, (after(open_question(TWO, rows[0]), first),)),
                             Decided(SERVE_TWO, ended=(end,))),
                 (after(no_contract(rows[1]), first), after(no_contract(rows[2]), first)), first)


def test_code_is_not_removed_while_another_build_of_the_run_has_it() -> None:
    first = two_contracts()
    gone = ONE.changed("two", removed=("serve",))
    lost = follow_claim(SECOND, ONE.graph, gone.graph).claim
    kept, script = later(gone, FIRST, SCRIPT)
    run = make_run(gone, (kept, lost, script), (Decided(gone, (after(open_question(gone, kept), first),)),),
                   (after(removed(gone, SECOND, ONE), first), after(no_contract(script), first)), first)
    assert run.problems(first) == ()
    other = replace(TWO.graph.inventory, build_profile="debug", inventory_id="inventory-debug", snapshot=gone.snapshot)
    part = replace(run.saved.uncovered, inventories=(*run.saved.uncovered.inventories, other))
    saved = replace(run.saved, uncovered=part, record=replace(run.saved.record, uncovered=part.index))
    assert "the code of claim V-2 was called removed but a build of the run has it" in check_run(saved, run.bundles)


def test_the_two_schemas_describe_shared_records_alike() -> None:
    """A round item or a move is the same record in a bundle and among the uncovered claims."""
    folder = ROOT / "docs/schemas/lean"
    run, rounds = (json.loads((folder / f"{name}.schema.json").read_text())["$defs"]
                   for name in ("lean-run-record", "lean-maintenance-round"))
    shared = run.keys() & rounds.keys()
    assert {"round_item", "claim_move", "earlier_decision", "cost"} <= shared
    assert {name for name in shared if run[name] != rounds[name]} == set()
