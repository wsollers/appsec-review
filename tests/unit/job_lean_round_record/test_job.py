"""The job saves every claim of a run once, says what is missing, and a later run can start from it."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_model_generation.settings import ModelGenerationSettings, PreviousModels
from appsec_review.jobs.job_lean_round_record.job import build_job
from appsec_review.jobs.job_lean_round_record.records import round_folder
from appsec_review.jobs.job_lean_statement_check.records import QuestionResult, QuestionRow
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.bundle import load_correspondence_part
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.dependencies import Grounds
from appsec_review.lean.determination.identity import Cost, SourceLocation
from appsec_review.lean.determination.inventory import IncompleteUnit
from appsec_review.lean.determination.result import DeterminationResult, ScriptedAnswer
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.statement_check import outside_answer_task
from appsec_review.lean.determination.tracing import follow_claim
from appsec_review.lean.extract.compiled_modules import INDEX_NAME
from appsec_review.runtime.resume import ResumePlanner
from tests.unit.lean_determination.examples import (
    AUTHOR,
    CHECKER,
    PATH,
    Target,
    buffered,
    called_by,
    claim,
    confirmed,
    freeze,
    refuted,
    removed,
    seen,
    sha,
    shared,
)

from .bench import CHECK, COMPARE, DECIDE, FREE, FREEZE, MODEL, SECRET, Outcome, Upstream, record

ONE = Target()
TWO = ONE.changed("two")
SERVE = {"component": "serving", "scope": ("serve", "parse", "read_u16"), "called": ("serve",)}
FIRST = claim(ONE)
SECOND = claim(ONE, claim_id="V-2", locations=(SourceLocation(PATH, 24, None, None, "serve", sha("line")),))
SCRIPT = claim(ONE, claim_id="V-3", locations=(SourceLocation("deploy/run.py", 3, None, None, None, sha("script")),))
ALL = (FIRST, SECOND, SCRIPT)
STATEMENT = freeze(ONE, FIRST)


def serving(target: Target) -> Target:
    return replace(target, **SERVE)


def loose(row: Claim) -> DeterminationResult:
    return undecided(row, V.UndecidedReason.NO_COMPONENT_CONTRACT, "No contract covers its code.")


def still_open(target: Target, row: Claim, **cost: int) -> DeterminationResult:
    return undecided(row, V.UndecidedReason.CORRESPONDENCE_MISSING, "No comparison ran.", contract=target.contract.ref,
                     cost=Cost(cost_microusd=0, **cost))


def first_run(**changes: Any) -> Upstream:
    """``V-1`` is confirmed, ``V-2`` was undecided before the proofs began, and ``V-3`` has no contract."""
    unfrozen = (still_open(serving(ONE), SECOND, wall_ms=300), loose(SCRIPT))
    return replace(Upstream(ONE, ALL, (ONE, serving(ONE)), propositions=(STATEMENT,), unfrozen=unfrozen,
                            results=(confirmed(ONE, FIRST, STATEMENT), *unfrozen)), **changes)


def later(*rows: Claim) -> tuple[Claim, ...]:
    """The claims as the second run has them. Nothing about their code changed."""
    return tuple(replace(row, snapshot=TWO.snapshot).with_gaps() for row in rows)


def next_run(before: Outcome, contracts: tuple[Target, ...], *results: DeterminationResult, **changes: Any) -> Upstream:
    """A second run that decided nothing anew. A result without a predecessor would drop the claim's history."""
    made = tuple(before.after(row) for row in results)
    return replace(Upstream(TWO, later(*ALL), contracts, unfrozen=made, results=made), **changes)


def saved(root: Path, up: Upstream, previous: Outcome | None = None, **settings: Any) -> Outcome:
    made = record(root, up, previous, **settings)
    assert isinstance(made, Outcome)
    return made


def refused(root: Path, up: Upstream, message: str, previous: Outcome | None = None, **settings: Any) -> None:
    with pytest.raises(Exception, match=message):
        record(root, up, previous, **settings)


def resumed(root: Path) -> tuple[tuple[str, ...], str | None]:
    """Why a resume of the latest run repeats this job, and the finished attempt it found."""
    config = load_config(root / "appsec-review.toml")
    run_root = max(row for row in config.runtime.runs_dir.iterdir() if (row / "jobs").is_dir())
    return ResumePlanner(config, run_root, (build_job(),), "").accepted(build_job())


def test_every_claim_of_a_finished_run_is_in_one_part(tmp_path: Path) -> None:
    made = saved(tmp_path, first_run())
    assert made.where == {"V-1": "packet", "V-2": "serving", "V-3": None}
    assert {row.claims.whole for row in made.parts.values()} == {made.run.claims.ref}
    assert made.result("V-1").outcome is V.Outcome.CONFIRMED
    assert (made.status["terminal_status"], made.run.record.complete, made.gaps) == ("SUCCEEDED", True, {})
    assert {row.job_id for row in made.run.record.jobs} >= {MODEL, COMPARE, FREEZE, CHECK, DECIDE}


def test_each_cost_is_counted_once(tmp_path: Path) -> None:
    question = QuestionRow(V.CheckSubject.LEAN_STATEMENT, "unanswered", sha("asked"), QuestionResult.FAILED, sha("request"),
                           None, None, "The model stopped.", None, Cost(wall_ms=7, model_calls=1, cost_microusd=0))
    made = saved(tmp_path, first_run(failed_questions=(question,), contracts=(ONE,), unfrozen=(
        still_open(ONE, SECOND, wall_ms=300), loose(SCRIPT)), results=(
        confirmed(ONE, FIRST, STATEMENT), still_open(ONE, SECOND, wall_ms=300), loose(SCRIPT))))
    # The model, the statement, the decision, the claim the freeze job settled, two preparations and the question.
    assert made.run.record.cost.wall_ms == 5 + 40 + 90 + 300 + 2 * 1000 + 7
    assert made.run.record.cost.model_calls == 1 + 1


def test_the_written_settings_start_the_next_run(tmp_path: Path) -> None:
    before = saved(tmp_path, first_run())
    now = saved(tmp_path, next_run(before, (TWO, serving(TWO)), still_open(TWO, later(FIRST)[0]),
                                   still_open(serving(TWO), later(SECOND)[0]), loose(later(SCRIPT)[0])), before)
    assert now.run.record.previous_run == before.run.record.ref
    assert now.where == before.where and now.run.record.complete
    packet = now.parts["packet"]
    assert [row.decision.result.id for row in packet.history if row.decision] == [before.result("V-1").result_id]
    assert packet.moves == ()


def test_the_next_run_is_given_what_this_one_compiled(tmp_path: Path) -> None:
    index = (A.LEAN_MODEL_GENERATION_TOOL_IO, INDEX_NAME, b"{}")
    models = saved(tmp_path, first_run(extra=(index,))).settings["previous_models"]
    assert (tmp_path / models["path"] / INDEX_NAME).read_bytes() == b"{}" and models["sha256"] == sha("{}")
    assert ModelGenerationSettings.from_mapping({"previous_models": models}).previous_models == PreviousModels(**models)


def test_what_was_found_about_a_description_reaches_the_next_comparison(tmp_path: Path) -> None:
    """The next run does not compare an unchanged function again, so it would never see the contradiction."""
    found = called_by(ONE, "parse")
    assert found.contradictions
    name = f"{round_folder(ONE.component)}/{sha(found.tests_id)}.json"
    made = saved(tmp_path, first_run(extra=((A.LEAN_DESCRIPTION_TESTS, name, json.dumps(found.to_dict()).encode()),)))
    assert {row["contract_id"]: load_correspondence_part(tmp_path / row["path"], row["sha256"]).description_tests
            for row in made.settings["previous_rounds"]} == {"packet": (found,), "serving": ()}


def test_a_lost_difference_of_the_comparison_is_refused(tmp_path: Path) -> None:
    up = first_run(differing=(seen(ONE, claim=None),))
    refused(tmp_path, replace(up, real=lambda _: {A.LEAN_COMPARISON_DISAGREEMENT: {}}), "a record of a wrong model is missing")


def test_a_lost_record_of_a_wrong_description_is_refused(tmp_path: Path) -> None:
    found = called_by(ONE, "parse")
    row = (A.LEAN_BROKEN_DESCRIPTION, f"{found.ref.sha256}.json", json.dumps(found.to_dict()).encode())
    refused(tmp_path, first_run(extra=(row,)), "a record of a wrong description is missing")


def test_a_lost_answer_about_an_outside_function_is_refused(tmp_path: Path) -> None:
    """Without it a later run could ask again and get another answer."""
    found = outside_answer_task(ScriptedAnswer("atoi", (), "7", ()), AUTHOR).answered(
        CHECKER, V.CheckAnswer.NO, "See the manual.", response_sha256=sha("answer"), cost=Cost(model_calls=1))
    row = (A.LEAN_OUTSIDE_ANSWER_CHECK, f"{found.ref.sha256}.json", json.dumps(found.to_dict()).encode())
    refused(tmp_path, first_run(extra=(row,)), "an answer about an outside function is missing")


def test_a_setting_may_name_the_saved_file_instead_of_its_folder(tmp_path: Path) -> None:
    before = saved(tmp_path, first_run())
    written = before.settings
    named = {"previous_run": {**written["previous_run"], "path": f"{written['previous_run']['path']}/run.json"},
             "previous_rounds": [{**row, "path": f"{row['path']}/bundle.json"} for row in written["previous_rounds"]]}
    now = saved(tmp_path, next_run(before, (TWO, serving(TWO)), still_open(TWO, later(FIRST)[0]),
                                   still_open(serving(TWO), later(SECOND)[0]), loose(later(SCRIPT)[0])), before,
                continues=named)
    assert now.run.record.previous_run == before.run.record.ref and now.where == before.where


@pytest.mark.parametrize(("contracts", "home", "reasons"), [
    ((TWO, serving(TWO)), {"V-1": "serving", "V-2": None, "V-3": "packet"},
     {"V-1": "coverage_changed", "V-2": "coverage_changed", "V-3": "coverage_changed"}),
    ((serving(TWO),), {"V-1": None, "V-2": "serving", "V-3": None}, {"V-1": "contract_removed"}),
], ids=["claims change places", "a contract is gone"])
def test_a_moved_claim_keeps_its_history(tmp_path: Path, contracts: tuple[Target, ...], home: dict[str, str | None],
                                         reasons: dict[str, str]) -> None:
    before, by_name = saved(tmp_path, first_run()), {row.component: row for row in contracts}
    results = [loose(row) if home[row.claim_id] is None else still_open(by_name[str(home[row.claim_id])], row)
               for row in later(*ALL)]
    lost = RoundItem(V.ItemKind.PROPOSITION, "proposition:V-1", V.Disposition.INVALIDATED, "Another contract.", (), None,
                     None, STATEMENT.ref, None, FREE)
    now = saved(tmp_path, next_run(before, contracts, *results, freeze_items=(lost,)), before)
    assert now.where == home
    items = {name: part.items if name is None else part.record.items for name, part in now.parts.items()}
    assert [name for name, rows in items.items() if lost in rows] == [home["V-1"]]
    assert {row.claim_id: row.reason.value for part in now.parts.values() for row in part.moves} == reasons
    earlier = now.result("V-1").previous
    assert earlier is not None and earlier.outcome is V.Outcome.CONFIRMED
    assert now.result("V-1").outcome is V.Outcome.UNDECIDED


def test_a_kept_statement_still_names_the_earlier_contract(tmp_path: Path) -> None:
    before = saved(tmp_path, first_run())
    first, second, script = later(*ALL)
    settled = (before.after(still_open(serving(TWO), second)), before.after(loose(script)))
    now = saved(tmp_path, Upstream(TWO, (first, second, script), (TWO, serving(TWO)), propositions=(STATEMENT,),
                                   unfrozen=settled, results=(before.after(confirmed(TWO, first, STATEMENT)), *settled)), before)
    packet, = (row for row in now.rounds if row.contract_id == "packet")
    assert packet.propositions == (STATEMENT,) and STATEMENT.contract != packet.contract.ref
    assert now.where == before.where and now.result("V-1").outcome is V.Outcome.CONFIRMED
    assert [row.disposition for row in packet.record.items if row.kind is V.ItemKind.PROPOSITION] == [V.Disposition.REUSED]


def test_an_undecided_result_need_not_name_its_contract(tmp_path: Path) -> None:
    bare = undecided(FIRST, V.UndecidedReason.TOOL_FAILURE, "The evidence could not be recorded.", cost=FREE)
    unfrozen = first_run().unfrozen
    made = saved(tmp_path, first_run(results=(bare, *unfrozen), homes={"V-1": "packet"}))
    assert made.where["V-1"] == "packet" and made.result("V-1") == bare
    assert not made.run.record.complete and set(made.gaps) == {"claims"}


def test_a_dropped_claim_is_refused(tmp_path: Path) -> None:
    before = saved(tmp_path, first_run())
    claims = later(FIRST, SECOND)
    refused(tmp_path, next_run(before, (TWO, serving(TWO)), still_open(TWO, claims[0]), still_open(serving(TWO), claims[1]),
                               claims=claims), "the earlier decision for claim V-3 is followed 0 times", before)


def test_a_result_that_hides_the_earlier_decision_is_refused(tmp_path: Path) -> None:
    before = saved(tmp_path, first_run())
    results = tuple(still_open(TWO, row) for row in later(*ALL))
    refused(tmp_path, Upstream(TWO, later(*ALL), (TWO,), unfrozen=results, results=results),
            "claim V-1 was decided before but its result is called fresh", before)


def test_a_claim_whose_code_is_gone_stays_with_its_contract(tmp_path: Path) -> None:
    before = saved(tmp_path, first_run())
    gone = replace(ONE.changed("two", removed=("serve",)), describes=None, called=("parse",))
    first, script = later(FIRST, SCRIPT)
    second = follow_claim(SECOND, ONE.graph, gone.graph).claim
    settled = tuple(before.after(row) for row in (still_open(gone, first), loose(script)))
    contracts = (gone, replace(serving(gone), scope=("parse", "read_u16"), called=("parse",)))
    now = saved(tmp_path, Upstream(gone, (first, second, script), contracts, unfrozen=settled,
                                   results=(*settled, before.after(removed(gone, SECOND, ONE)))), before)
    assert now.where["V-2"] == "serving"
    assert now.result("V-2").outcome is V.Outcome.CODE_REMOVED


def test_claims_that_an_unfinished_job_did_not_answer_stay_undecided(tmp_path: Path) -> None:
    before = saved(tmp_path, first_run())
    settled = before.after(loose(later(SCRIPT)[0]))
    made = saved(tmp_path, Upstream(TWO, later(*ALL), (TWO, serving(TWO)), unfrozen=(settled,), unfinished=frozenset({DECIDE})),
                 before)
    assert made.where == {"V-1": "packet", "V-2": "serving", "V-3": None}
    first = made.result("V-1")
    assert (first.outcome, first.undecided_reason) == (V.Outcome.UNDECIDED, V.UndecidedReason.TOOL_FAILURE)
    assert first.previous is not None and first.previous.outcome is V.Outcome.CONFIRMED
    assert made.result("V-3") == settled
    assert not made.run.record.complete and made.status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert set(made.gaps) == {DECIDE, "claims"} and made.gaps[DECIDE] == f"{DECIDE} did not finish"


@pytest.mark.parametrize("job", [COMPARE, FREEZE, CHECK, DECIDE])
def test_no_claim_is_lost_when_a_job_crashed_twice(tmp_path: Path, job: str) -> None:
    made = saved(tmp_path, first_run(crashed=frozenset({job}), propositions=(), unfrozen=(), results=()))
    assert set(made.where) == {row.claim_id for row in ALL}
    assert all(made.result(name).outcome is V.Outcome.UNDECIDED for name in made.where)
    assert {job, "claims"} <= set(made.gaps) and not made.run.record.complete


def test_a_job_that_reported_gaps_makes_the_run_incomplete(tmp_path: Path) -> None:
    made = saved(tmp_path, first_run(gaps=frozenset({COMPARE})))
    state = next(row for row in made.run.record.jobs if row.job_id == COMPARE)
    assert [(row.code.value, row.count) for row in state.gaps] == [("producer_failed", 1)]
    assert not made.run.record.complete and set(made.gaps) == {COMPARE}


def test_a_build_that_mostly_failed_is_named(tmp_path: Path) -> None:
    broken = tuple(IncompleteUnit(f"src/{index}.cpp", "no such header") for index in range(3))
    target = replace(ONE, files=4, incomplete=broken)
    made = saved(tmp_path, Upstream(target, (SCRIPT,), (target,), unfrozen=(loose(SCRIPT),), results=(loose(SCRIPT),)))
    assert not made.run.record.complete and set(made.gaps) == {"release"}
    assert "3 of 4 files of build profile release did not compile" in made.gaps["release"]


def test_a_contract_without_a_model_is_named_and_its_claims_are_kept(tmp_path: Path) -> None:
    before = saved(tmp_path, first_run())
    results = (loose(later(FIRST)[0]), still_open(serving(TWO), later(SECOND)[0]), loose(later(SCRIPT)[0]))
    now = saved(tmp_path, next_run(before, (serving(TWO),), *results, failed=(TWO,)), before)
    assert [(row.contract.id, row.explanation) for row in now.run.record.without_round] == [
        ("packet", "Clang ran out of memory.")]
    assert [(row.claim_id, row.reason) for row in now.run.uncovered.moves] == [("V-1", V.MoveReason.NO_MODEL)]
    assert now.result("V-1").previous is not None and not now.run.record.complete
    assert "Clang ran out of memory" in now.gaps["packet"]


def test_a_resume_does_not_repeat_a_saved_round(tmp_path: Path) -> None:
    made = saved(tmp_path, Upstream(ONE, ALL, (serving(ONE),), failed=(ONE,), unfinished=frozenset({DECIDE})))
    assert set(made.gaps) == {"packet", DECIDE, "claims"} and not made.run.record.complete
    assert resumed(tmp_path) == ((), made.folder.parent.resolve().name)


NO_BUILD: dict[str, Any] = {"real": lambda _: {A.LEAN_SNAPSHOT_INVENTORY: {}}}


@pytest.mark.parametrize("build", [{}, NO_BUILD], ids=["measured", "no build"])
def test_a_run_without_any_model_saves_nothing_and_says_why(tmp_path: Path, build: dict[str, Any]) -> None:
    status = record(tmp_path, Upstream(ONE, ALL, failed=(ONE, serving(ONE)), **build))
    assert not isinstance(status, Outcome) and status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert status["gaps"] == [(name, f"{name} got no model: Clang ran out of memory.") for name in ("packet", "serving")]
    assert resumed(tmp_path)[0] == ()


def test_the_earlier_run_still_starts_the_next_one_when_nothing_was_saved(tmp_path: Path) -> None:
    before = saved(tmp_path, first_run())
    status = record(tmp_path, Upstream(TWO, later(*ALL), failed=(TWO, serving(TWO))), before)
    assert not isinstance(status, Outcome) and status["terminal_status"] == "COMPLETED_WITH_GAPS"
    now = saved(tmp_path, next_run(before, (TWO, serving(TWO)), still_open(TWO, later(FIRST)[0]),
                                   still_open(serving(TWO), later(SECOND)[0]), loose(later(SCRIPT)[0])), before)
    assert now.run.record.previous_run == before.run.record.ref


def test_a_contract_file_that_cannot_be_used_is_not_taken_for_none(tmp_path: Path) -> None:
    status = record(tmp_path, Upstream(ONE, ALL, unreadable=("component contract packet.json cannot be used: no title",)))
    assert not isinstance(status, Outcome) and status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert status["gaps"] == [("contracts", "This run found no contract for the target, and component contract "
                               "packet.json cannot be used: no title")]


def test_an_unanswered_claim_names_its_contract_without_a_model(tmp_path: Path) -> None:
    before = saved(tmp_path, first_run())
    now = saved(tmp_path, Upstream(TWO, later(*ALL), (serving(TWO),), failed=(TWO,)), before)
    assert now.where["V-1"] is None
    first = now.result("V-1")
    assert first.contract == TWO.contract.ref and first.model is None
    assert first.previous is not None and first.previous.outcome is V.Outcome.CONFIRMED
    assert "Contract packet got no model in this run" in first.explanation


@pytest.mark.parametrize("build", [{}, NO_BUILD], ids=["measured", "no build"])
def test_nothing_to_save(tmp_path: Path, build: dict[str, Any]) -> None:
    status = record(tmp_path, Upstream(ONE, ALL, **build))
    assert not isinstance(status, Outcome) and status["terminal_status"] == "NOT_APPLICABLE"


@pytest.mark.parametrize("build", [{}, NO_BUILD], ids=["measured", "no build"])
def test_without_a_contract_the_earlier_run_still_starts_the_next_one(tmp_path: Path, build: dict[str, Any]) -> None:
    before = saved(tmp_path, first_run())
    status = record(tmp_path, Upstream(TWO, later(*ALL), **build), before)
    assert not isinstance(status, Outcome) and status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert status["gaps"] == [("contracts", "No contract is for this target, so the claims of the earlier run were "
                               "not judged again")]
    assert resumed(tmp_path)[0] == ()
    now = saved(tmp_path, next_run(before, (TWO, serving(TWO)), still_open(TWO, later(FIRST)[0]),
                                   still_open(serving(TWO), later(SECOND)[0]), loose(later(SCRIPT)[0])), before)
    assert now.run.record.previous_run == before.run.record.ref


@pytest.mark.parametrize(("changes", "message"), [
    ({"summary": False}, "left no summary.json"),
    ({"unfinished": frozenset({A.LEAN_CLAIM_SET.job})}, "job_lean_claim_intake:lean_claim_set has no completed instance"),
    ({"failed": (ONE,), "contracts": (serving(ONE),)},
     "claim V-1 was made for contract packet, but the claim belongs to no contract"),
    ({"results": (confirmed(ONE, FIRST, STATEMENT), *(loose(row) for row in (SECOND, SECOND, SCRIPT)))}, "duplicate identifiers"),
    ({"results": (loose(claim(ONE, title="Another title")),)}, "does not have"),
], ids=["no summary", "no claims", "a statement for a contract without a model", "two results", "another claim"])
def test_a_run_that_cannot_be_saved_is_refused(tmp_path: Path, changes: dict[str, Any], message: str) -> None:
    refused(tmp_path, first_run(**changes), message)


def test_a_refused_round_ends_with_gaps_under_dagster(tmp_path: Path) -> None:
    """``record`` also checks that a later job of the same run then finds no saved run, instead of failing."""
    status = record(tmp_path, first_run(summary=False), guarded=True)
    assert not isinstance(status, Outcome) and status["terminal_status"] == "COMPLETED_WITH_GAPS"
    (_, reason), = status["gaps"]
    assert "left no summary.json" in reason and resumed(tmp_path)[0] == ()


def test_the_job_is_off_unless_it_is_switched_on(tmp_path: Path) -> None:
    refused(tmp_path, first_run(), "disabled", enabled=False)


def with_facts(target: Target, *others: Target, facts_of: tuple[Target, ...]) -> Upstream:
    row = claim(target)
    statement = freeze(target, row)
    return Upstream(target, (row,), (target, *others), propositions=(statement,),
                    results=(refuted(target, row, statement),), facts_of=facts_of)


def test_no_file_tells_how_a_search_ended(tmp_path: Path) -> None:
    target = buffered()
    made = saved(tmp_path, replace(with_facts(target, facts_of=(target,)), gaps=frozenset({DECIDE})))
    packet = made.rounds[0]
    assert packet.fact_proofs and {row.reason for row in packet.record.items if row.kind is V.ItemKind.FACT} == {
        "There was no earlier record for this statement."}
    files = [row for row in made.folder.rglob("*") if row.is_file()]
    assert packet.sources and not any(SECRET.encode() in row.read_bytes() for row in files)


def test_a_result_may_rest_on_what_another_contract_proved(tmp_path: Path) -> None:
    target = shared()
    theirs = target.beside[0]
    row = claim(target)
    assert Grounds.of(freeze(target, row), target.state).parts
    made = saved(tmp_path, with_facts(target, theirs, facts_of=(target, theirs)))
    assert {item.fact for item in made.parts["buffers"].fact_proofs} == {"buffer-count"}
    refused(tmp_path, with_facts(target, theirs, facts_of=(target,)), "was not published")
