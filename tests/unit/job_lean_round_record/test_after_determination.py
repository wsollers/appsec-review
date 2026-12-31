"""Rounds of what the determination job publishes, and later runs of that job that start from them.

The determination job runs with scripted tools. The other jobs' documents are made up.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
import shutil
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.jobs.artifacts import LEAN_ROUND_BUNDLE, LEAN_RUN_RECORD
from appsec_review.jobs import job_lean_determination, job_lean_fact_proof
from appsec_review.jobs.job_lean_determination import proving
from appsec_review.jobs.job_lean_round_record.records import round_folder
from appsec_review.lean.determination.bundle import RoundBundle
from appsec_review.lean.determination.identity import DocumentRef
from appsec_review.lean.determination.model import ModelDisagreement
from appsec_review.lean.determination.run_record import SavedRun
from appsec_review.lean.determination.vocabulary import (
    DecisionBasis,
    Disposition,
    ItemKind,
    MoveReason,
)
from appsec_review.runtime import Artifact
from tests.unit.job_lean_determination import run as D5
from tests.unit.job_lean_determination.test_broken_descriptions import broke
from tests.unit.job_lean_determination.test_outside_answers import ATOI, NOT_SUPPORTED, agents, relies_on
from tests.unit.job_lean_determination.test_rounds import WITHOUT_PARSE, gone, pinned, without_parse
from tests.unit.job_lean_determination.test_shared_facts import given as shared_given
from tests.unit.job_lean_determination.test_shared_facts import place as shared_place
from tests.unit.job_lean_round_record.bench import Outcome, Upstream, record
from tests.unit.job_lean_statement_check.scene import BUFFER_SOURCE, checker
from tests.unit.lean_determination.examples import Target, describing, seen
from tests.unit.lean_determination.runs import no_contract

REFUTED = ("refuted", None)


def one_run(root: Path, given: D5.Given, previous: Outcome | None = None, *, facts: bool = True,
            facts_failed: bool = False, differing: tuple[ModelDisagreement, ...] = (), **settings: Any) -> tuple[D5.Ran, Outcome]:
    """Both jobs of one run. They read the folders that the round job of ``previous`` wrote.

    Without ``facts`` the job for facts leaves nothing behind. With ``facts_failed`` it failed twice.
    ``differing`` are the inputs on which the comparison found a wrong model.
    """
    done: list[D5.Ran] = []
    jobs = (*((job_lean_fact_proof,) if facts else ()), job_lean_determination)
    with_gaps = {job_lean_fact_proof.JOB_ID} if facts_failed else set()

    def copy_run(to: Path, run: SavedRun, _: object) -> DocumentRef:
        shutil.copytree(previous.folder / LEAN_RUN_RECORD.name, to)
        return run.ref

    def copy_round(to: Path, bundle: RoundBundle) -> DocumentRef:
        shutil.copytree(previous.folder / LEAN_ROUND_BUNDLE.name / round_folder(bundle.contract_id), to)
        return bundle.ref

    def files(run_id: str) -> Mapping[Artifact, Mapping[str, bytes]]:
        (root / "decided").mkdir(exist_ok=True)
        before = {"previous": previous.rounds, "previous_run": previous.run} if previous else {}
        found = {"files": D5.differing(given, *differing)} if differing else {}
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(D5, "save_run", copy_run)
            patch.setattr(D5, "save_bundle", copy_round)
            ran = D5.run(root / "decided", given, name=run_id, facts=facts and not facts_failed,
                         facts_failed=facts_failed, **before, **found, **settings)
        done.append(ran)
        units = {job_lean_determination.JOB_ID: ran.unit,
                 **({job_lean_fact_proof.JOB_ID: ran.facts_unit} if facts and not facts_failed else {})}
        with_gaps.update(job_id for job_id, unit in units.items() if unit["gaps"])
        return {artifact: {path.relative_to(folder).as_posix(): path.read_bytes()
                           for path in sorted(folder.rglob("*")) if path.is_file()}
                for job in jobs for artifact in job.PRODUCES for folder in [ran.folder(artifact)]}

    saved = record(root, Upstream(given.target, given.claims, given.places, propositions=given.statements,
                                  unfrozen=given.settled, checker=checker().agent, real=files, gaps=with_gaps,
                                  differing=differing,
                                  unfinished=frozenset() if facts else frozenset({job_lean_fact_proof.JOB_ID})),
                   previous)
    assert isinstance(saved, Outcome)
    ran, = done
    assert {row.claim.id: row for part in saved.parts.values() for row in part.results} == ran.results
    return ran, saved


def two(place: Target, before: D5.Given | None = None) -> D5.Given:
    """Two claims about ``parse``, with the statements of an earlier run if there was one."""
    old = {row.claim.id: row for row in before.statements} if before else {}
    return D5.Given.of(place, D5.finding(place), D5.finding(place, 2, statement="Another one."),
                       **({"freezes": lambda _, row: old[row.claim_id]} if old else {}))


def test_a_decision_is_kept_over_three_runs(tmp_path: Path) -> None:
    ran, saved = one_run(tmp_path, two(D5.target()))
    proof = ran.results["V-1"].proof
    assert ran.decided == {"V-1": REFUTED, "V-2": REFUTED} and saved.run.record.complete
    for name, basis in (("unrelated", DecisionBasis.CARRIED_OVER), ("serve", DecisionBasis.RECHECKED)):
        ran, saved = one_run(tmp_path, two(D5.edited(ran.given.target, name), ran.given), saved)
        assert ran.decided == {"V-1": REFUTED, "V-2": REFUTED} and not ran.writer.requests
        assert ran.results["V-1"].proof == proof and ran.results["V-1"].basis is basis
        assert saved.status["terminal_status"] == "SUCCEEDED" and saved.run.record.complete
        assert saved.where == {"V-1": "packet", "V-2": "packet"}
        bundle, = saved.rounds
        assert set(bundle.sources) == {key for row in ran.results.values() for key in row.proof.source_sha256s}
        assert not bundle.moves


def test_the_proofs_of_two_contracts_are_kept_and_counted_once(tmp_path: Path) -> None:
    ran, saved = one_run(tmp_path, shared_given(shared_place()), source=BUFFER_SOURCE)
    for changed in (None, "buffer_drop"):
        if changed:
            ran, saved = one_run(tmp_path, shared_given(D5.edited(ran.given.target, changed)), saved,
                                 source=BUFFER_SOURCE)
        assert ran.decided == {"V-1": REFUTED} and saved.run.record.complete
        assert {name: len(part.fact_proofs) for name, part in saved.parts.items() if name} == {"buffers": 3, "packet": 1}
        items = [row for part in saved.rounds for row in part.record.items if row.kind is ItemKind.FACT]
        assert [row.cost for row in items] == [row.item.cost for row in sorted(ran.facts, key=lambda row: row.contract_id)]
        assert saved.run.record.cost.model_calls == len(ran.writer.requests) + len(ran.given.statements)
    assert [row.disposition for row in items].count(Disposition.REUSED) == 3


def test_a_run_whose_job_for_facts_failed_twice_is_saved(tmp_path: Path) -> None:
    ran, saved = one_run(tmp_path, shared_given(shared_place()), source=BUFFER_SOURCE, facts_failed=True)
    assert ran.decided == {"V-1": ("undecided", "internal_fact_not_proved")}
    assert not any(part.fact_proofs for part in saved.parts.values()) and not saved.run.record.complete


@pytest.mark.parametrize("reason", ["model_contradicted", "description_contradicted"])
def test_what_a_search_found_reopens_a_kept_refutation_and_counts_in_the_next_run(tmp_path: Path, reason: str) -> None:
    """The second run keeps the refutation of V-1, until its search for V-2 shows a wrong model or description."""
    def searched(row: Any, statement: Any) -> Any:
        if row.claim_id != "V-2" or ran is not first:
            return D5.passes(statement)
        return D5.passes(statement, disagreements=("n = 3: 0 and 7",)) if reason == "model_contradicted" else broke(statement)

    def frozen(place: Target, row: Any) -> Any:
        return first.given.statements[0] if row.claim_id == "V-1" else D5.freeze(place, row)

    place = pinned(D5.target(**describing("parse")))
    first, saved = one_run(tmp_path, D5.Given.of(place, D5.finding(place)))
    ran, proof = first, first.results["V-1"].proof
    assert ran.decided == {"V-1": REFUTED}
    for changed, evidence in (("unrelated", proof), ("serve", None)):
        place = D5.edited(ran.given.target, changed)
        given = D5.Given.of(place, D5.finding(place), D5.finding(place, 2), freezes=frozen)
        ran, saved = one_run(tmp_path, given, saved, searched=searched)
        assert ran.decided["V-1"] == ("undecided", reason) and not ran.writer.requests
        assert ran.results["V-1"].proof == evidence and ran.decided["V-2"][0] == "undecided"
        bundle, = saved.rounds
        models = (*bundle.disagreements, *bundle.kept_disagreements)
        said = [row for row in (*bundle.description_tests, *bundle.kept_description_tests) if row.contradictions]
        assert (len(models), len(said)) == ((1, 0) if reason == "model_contradicted" else (0, 1))


def test_a_difference_that_the_comparison_found_counts_in_the_next_run(tmp_path: Path) -> None:
    place = D5.target()
    item = seen(place, "read_u16", claim=None)
    ran, saved = one_run(tmp_path, D5.Given.of(place, D5.finding(place)), differing=(item,))
    assert ran.decided == {"V-1": ("undecided", "model_contradicted")} and saved.rounds[0].disagreements == (item,)
    place = D5.edited(place, "read_u16")
    ran, saved = one_run(tmp_path, D5.Given.of(place, D5.finding(place)), saved)
    assert ran.decided == {"V-1": ("undecided", "model_contradicted")}
    assert saved.rounds[0].kept_disagreements == (item,)


def test_a_no_about_an_outside_function_outlasts_a_run_that_does_not_need_it(tmp_path: Path) -> None:
    """Every contract keeps it, since a finding of any of them can meet the same answer."""
    second = replace(D5.target(), component="server", scope=("unrelated",), called=("unrelated",))
    place = replace(D5.target(), beside=(second,))
    ran, saved = one_run(tmp_path, D5.Given.of(place, D5.finding(place)), writer=agents(lambda _: "no"), searched=relies_on(ATOI))
    said, = ran.outside_answers
    assert ran.decided == {"V-1": NOT_SUPPORTED} and len(saved.rounds) == 2
    assert all(said in part.statement_checks for part in saved.rounds)
    place = D5.edited(place, "parse")
    ran, saved = one_run(tmp_path, D5.Given.of(place, D5.finding(place)), saved)
    assert ran.decided == {"V-1": REFUTED} and not ran.outside_answers and saved.run.record.complete
    assert all(said in part.statement_checks for part in saved.rounds)


@pytest.mark.parametrize("needed", [True, False], ids=["needed", "not needed"])
def test_a_no_about_an_outside_function_outlasts_its_contract(tmp_path: Path, needed: bool) -> None:
    place = D5.target()
    ran, saved = one_run(tmp_path, D5.Given.of(place, D5.finding(place)), writer=agents(lambda _: "no"), searched=relies_on(ATOI))
    said, = ran.outside_answers
    place = D5.edited(place, "unrelated", component="other")
    ran, saved = one_run(tmp_path, D5.Given.of(place, D5.finding(place)), saved, **({"searched": relies_on(ATOI)} if needed else {}))
    assert ran.decided == {"V-1": NOT_SUPPORTED if needed else REFUTED} and not ran.outside_answers
    assert saved.where == {"V-1": "other"} and all(said in part.statement_checks for part in saved.rounds)


def test_a_tool_failure_is_saved_and_tried_again(tmp_path: Path) -> None:
    def breaks(_: object, statement: Any) -> Any:
        if statement.claim.id == "V-1":
            raise OSError("the container is gone")
        return D5.passes(statement)

    ran, saved = one_run(tmp_path, two(D5.target()), searched=breaks)
    assert ran.decided == {"V-1": ("undecided", "tool_failure"), "V-2": REFUTED}
    assert saved.status["terminal_status"] == "COMPLETED_WITH_GAPS" and not saved.run.record.complete
    assert "claims" in saved.gaps
    ran, saved = one_run(tmp_path, two(D5.edited(ran.given.target, "unrelated"), ran.given), saved)
    assert ran.decided == {"V-1": REFUTED, "V-2": REFUTED} and saved.run.record.complete
    assert ran.results["V-1"].previous.round_id == ran.results["V-2"].previous.round_id


def test_a_claim_that_ran_out_of_time_is_saved_and_decided_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = [0.0]

    def slowly(_: object) -> Any:
        now[0] += 40
        return D5.lemmas(D5.lemma("part"), more=True)

    limit = {"settings": {"proof_seconds": 60}}
    with monkeypatch.context() as patch:
        patch.setattr(proving, "time", SimpleNamespace(monotonic=lambda: now[0]))
        ran, saved = one_run(tmp_path, D5.Given.of(place := D5.target(), D5.finding(place)),
                             writer=D5.Writer(slowly), **limit)
    assert ran.decided == {"V-1": ("undecided", "resource_limit")} and "claims" in saved.gaps
    statement, = ran.given.statements
    given = D5.Given.of(place := D5.edited(place, "unrelated"), D5.finding(place), freezes=lambda *_: statement)
    ran, saved = one_run(tmp_path, given, saved, **limit)
    assert ran.decided == {"V-1": REFUTED} and saved.run.record.complete
    assert "stopped by a limit" in ran.results["V-1"].basis_reason


@pytest.mark.parametrize("failed", ["one proof check", "the whole job"])
def test_facts_that_were_not_proved_are_saved_and_tried_again(tmp_path: Path, failed: str) -> None:
    broken = {"facts": False} if failed == "the whole job" else D5.broken("proof check", "buffer_drop", "Buffer::drop")
    ran, saved = one_run(tmp_path, shared_given(shared_place()), source=BUFFER_SOURCE, **broken)
    assert ran.decided == {"V-1": ("undecided", "internal_fact_not_proved")}
    assert job_lean_fact_proof.JOB_ID in saved.gaps and not saved.run.record.complete
    ran, saved = one_run(tmp_path, shared_given(ran.given.target), saved, source=BUFFER_SOURCE)
    assert ran.decided == {"V-1": REFUTED} and saved.run.record.complete
    kept = [row.item.disposition for row in ran.facts].count(Disposition.REUSED)
    assert (len(ran.facts), kept) == (4, 0 if failed == "the whole job" else 3)


def test_removed_code_is_judged_in_the_round_that_had_it(tmp_path: Path) -> None:
    ran, saved = one_run(tmp_path, D5.Given.of(place := D5.target(), D5.finding(place)))
    decided = ran.results["V-1"]
    place = without_parse(place)
    for _ in range(2):
        ran, saved = one_run(tmp_path, gone(place), saved, source=WITHOUT_PARSE)
        assert ran.decided == {"V-1": ("code_removed", None)} and saved.where == {"V-1": "packet"}
        bundle, = saved.rounds
        assert [row.decision and row.decision.result for row in bundle.history] == [decided.ref]
        place = D5.edited(place, "serve")


def test_a_claim_moves_to_another_contract_and_back(tmp_path: Path) -> None:
    ran, saved = one_run(tmp_path, D5.Given.of(place := D5.target(), D5.finding(place)))
    for name in ("other", "packet"):
        place = D5.edited(place, "unrelated", component=name)
        ran, saved = one_run(tmp_path, D5.Given.of(place, D5.finding(place)), saved)
        assert ran.decided == {"V-1": REFUTED} and saved.where == {"V-1": name}
        assert ran.results["V-1"].basis is DecisionBasis.REDONE
        move, = saved.parts[name].moves
        assert (move.claim_id, move.to_contract, move.reason) == ("V-1", name, MoveReason.CONTRACT_REMOVED)


def test_a_claim_gets_a_contract_and_loses_it(tmp_path: Path) -> None:
    def covered(place: Target) -> D5.Given:
        return D5.Given.of(place, D5.finding(place), D5.finding(place, 2, statement="Another one."))

    def uncovered(place: Target, previous: Outcome | None = None) -> D5.Given:
        settled = no_contract(D5.finding(place))
        return D5.Given.of(place, *covered(place).claims, settled=(previous.after(settled) if previous else settled,))

    place = D5.target()
    ran, saved = one_run(tmp_path, uncovered(place))
    assert saved.where == {"V-1": None, "V-2": "packet"} and saved.run.record.complete
    place = D5.edited(place, "unrelated")
    ran, saved = one_run(tmp_path, covered(place), saved)
    assert ran.decided == {"V-1": REFUTED, "V-2": REFUTED} and saved.where == {"V-1": "packet", "V-2": "packet"}
    refuted = ran.results["V-1"]
    ran, saved = one_run(tmp_path, uncovered(D5.edited(place, "serve"), saved), saved)
    assert saved.where == {"V-1": None, "V-2": "packet"}
    assert ran.results["V-1"].previous.result == refuted.ref
    assert saved.run.uncovered.moves[0].reason is MoveReason.COVERAGE_CHANGED
