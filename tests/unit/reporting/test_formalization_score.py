"""The formalization scorer follows the published evaluation plan. All data here is made up."""
from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.interchange import GapCode, ProducerStatus
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided as without_answer
from appsec_review.lean.determination.bundle import recorded_clearances, recorded_disagreements, save_bundle
from appsec_review.lean.determination.claims import Claim, SourceLocation
from appsec_review.lean.determination.component import ExternalAssumption, FactKeepers
from appsec_review.lean.determination.dependencies import Grounds
from appsec_review.lean.determination.disagreements import KnownDisagreements
from appsec_review.lean.determination.facts import NOT_ATTEMPTED
from appsec_review.lean.determination.finding_words import FindingWords
from appsec_review.lean.determination.identity import Cost, Dependency, OutsideSource
from appsec_review.lean.determination.inventory import IncompleteUnit
from appsec_review.lean.determination.libraries import ThirdPartyCode
from appsec_review.lean.determination.model import BoundaryBody, BoundaryFunction, ComparedPlaces, ReturnReason
from appsec_review.lean.determination.result import CheckUse, FactUse, ScriptedAnswer
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.run_record import GapCount, JobState, save_run
from appsec_review.lean.determination.statement_check import failure_check, index_checks, outside_answer_task
from appsec_review.lean.determination.vocabulary import CheckAnswer
from appsec_review.reporting.formalization_answers import (
    ANSWERS_SCHEMA,
    Answer,
    Answers,
    BundledLibrary,
    agent_name,
    answers_from_parts,
    read_runs,
    who_answered,
)
from appsec_review.reporting.formalization_report import main, render
from appsec_review.reporting.formalization_score import (
    COMBINED,
    LABELS_SCHEMA,
    MANIFEST_SCHEMA,
    OUTSIDE_ANSWER_ERRORS,
    PLANTED_SCHEMA,
    READ_NOT_PROVED,
    SECOND_LABELS_SCHEMA,
    UNTESTED_READING,
    Case,
    FindingSet,
    Label,
    agents,
    best_for_tools,
    decide_github,
    decide_value,
    exact_interval,
    is_right,
    left_undecided,
    load_sets,
    is_silent_carry_over,
    mcnemar_p,
    outcome_of,
    outside_answer_tests,
    planted_sets,
    planted_summary,
    round_state,
    round_summary,
    safety,
    score,
    score_manifest,
    settle,
    upper_bound,
    views,
    with_outside_answers,
    wrongly_dismissed,
)
from tests.unit.lean_determination.examples import (
    AUTHOR,
    CHECKER,
    FACT,
    PATH,
    Target,
    buffered,
    claim,
    claim_set,
    closed,
    confirmed,
    finished,
    follows,
    freeze,
    function,
    native,
    part_checks,
    refuted,
    seen,
    sha,
    shared,
    tool,
)
from tests.unit.lean_determination.runs import DONE, Decided, Run, after, make_run, no_contract
from tests.unit.lean_determination.test_disagreements import answering, parts

YES, NO, UNSURE = V.CheckAnswer.YES, V.CheckAnswer.NO, V.CheckAnswer.CANNOT_TELL
KEPT, REDONE = V.DecisionBasis.CARRIED_OVER, V.DecisionBasis.REDONE
ASKED = {"provider": CHECKER.provider, "model": CHECKER.model, "prompt_sha256": CHECKER.prompt_sha256}
CONTRACTS = {"target": "demo", "contracts_dir": "contracts/demo"}
COMPARED = sha("contracts")


def says_refuted(key: str = "F", **changes: Any) -> Answer:
    return replace(Answer(key, "refuted", statement=YES, assumptions=YES), **changes)


def says_confirmed(key: str = "F", **changes: Any) -> Answer:
    return replace(Answer(key, "confirmed", statement=YES, started_at="entry", input_limits=YES, setup=YES), **changes)


def undecided(key: str = "F", **changes: Any) -> Answer:
    return replace(Answer(key, "undecided"), **changes)


def label(key: str = "F", real: bool = True, **changes: Any) -> Label:
    return replace(Label(key, "real" if real else "not_real", True, True, key, 0), **changes)


def case(real: bool = True, *, before: Answer | None = None, about: Label | None = None, **answers: Answer) -> Case:
    return Case(about or label(real=real), answers, before)


def group(real: int, false: int, pipeline_right: int, tool_right: int = 0, **tool: Any) -> list[Case]:
    """Cases with the not-real ones first. The pipeline is right on the first ones, CBMC on the last ones."""
    total, rows = real + false, []
    for index in range(total):
        key, is_real = f"F{index:03}", index >= false
        right = says_confirmed(key) if is_real else says_refuted(key)
        rows.append(Case(label(key, is_real), {
            "pipeline": right if index < pipeline_right else undecided(key),
            "cbmc": replace(right, **tool) if index >= total - tool_right else undecided(key),
            "esbmc": undecided(key), "sanitizers": undecided(key)}))
    return rows


def value(rows: list[Case], planted: int = 20) -> dict[str, Any]:
    return decide_value(rows, safety([FindingSet("L", "T", "fix_history", 0, tuple(rows), {})], certain=True), planted)


def test_a_baseline_has_no_row_where_it_was_not_run_but_the_pipeline_does() -> None:
    reading = Answer("A", "says_real")
    rows = [Case(label("A"), {"pipeline": says_confirmed("A"), "model_reading": reading}),
            Case(label("B", in_scope=False), {})]
    shown = {view["view"]: set(view["methods"]) for view in views(rows, 0, ("pipeline", "best_non_lean", "model_reading"))}
    assert shown["in scope"] == {"pipeline", "model_reading"}
    assert shown["out of scope"] == {"pipeline"}


def test_statistics_match_the_figures_in_the_plan() -> None:
    assert [round(upper_bound(hits, total, 0.05), 3) for hits, total in ((2, 40), (1, 37), (2, 37))] == [
        0.149, 0.122, 0.161]
    assert exact_interval(0, 20) == (0.0, pytest.approx(0.168, abs=0.001))
    assert exact_interval(0, 0) == (0.0, 1.0)
    assert (round(mcnemar_p(5, 0), 3), round(mcnemar_p(8, 2), 3), mcnemar_p(0, 0)) == (0.031, 0.055, 1.0)


@pytest.mark.parametrize(("answer", "unasked", "counts_as"), [
    (says_refuted(), False, "refuted"),
    (says_refuted(assumptions=UNSURE), True, "undecided"),
    (says_refuted(statement=None), False, "undecided"),
    (says_refuted(statement=None), True, "refuted"),
    (says_refuted(problems=("no proof",)), True, "undecided"),
    (says_confirmed(assumptions=NO), False, "confirmed"),
    (says_confirmed(statement=NO), True, "undecided"),
    (says_confirmed(input_limits=None), False, "undecided"),
    (says_confirmed(input_limits=None), True, "confirmed"),
    (says_confirmed(setup=NO), True, "undecided"),
    (says_confirmed(started_at="internal"), True, "undecided"),
    (says_confirmed(started_at="program", input_limits=None), False, "confirmed"),
    (says_confirmed(started_at="program", input_limits=None, setup=NO), True, "undecided"),
    (None, True, "undecided"),
])
def test_an_outcome_counts_only_with_its_evidence_and_checks(answer: Answer | None, unasked: bool,
                                                            counts_as: str) -> None:
    assert settle(answer, unasked=unasked) == counts_as


def test_a_rewritten_statement_does_not_count_as_a_first_try() -> None:
    assert settle(says_refuted(attempt=2), unasked=False) == "refuted"
    assert settle(says_refuted(attempt=2), unasked=False, first_try=True) == "undecided"


def test_combined_check_prefers_a_full_confirmation_and_ignores_sanitizer_refutations() -> None:
    raw = {"schema": ANSWERS_SCHEMA, "list_id": "L", "method": "sanitizers", "answers": [
        {"finding_id": "F", "outcome": "refuted", "statement": "yes", "assumptions": "yes"}]}
    silent = Answers.from_mapping(raw).rows["F"]
    assert outcome_of(case(sanitizers=silent), COMBINED, unasked=True) == "undecided"
    assert outcome_of(case(cbmc=says_refuted(), sanitizers=says_confirmed()), COMBINED, unasked=False) == "confirmed"
    assert outcome_of(case(cbmc=says_refuted(), sanitizers=says_confirmed(started_at="internal")), COMBINED,
                      unasked=False) == "refuted"


def test_a_wrong_refutation_counts_for_safety_even_when_it_was_not_accepted() -> None:
    rejected = case(pipeline=says_refuted(statement=NO, problems=("no proof",)))
    gone = case(pipeline=Answer("F", "code_removed"))
    assert wrongly_dismissed(rejected, "pipeline") and wrongly_dismissed(gone, "pipeline")
    assert not wrongly_dismissed(case(False, pipeline=says_refuted()), "pipeline")
    twice = [FindingSet(name, "T", source, 0, (rejected,), {}) for name, source in (("A", "smoke"), ("B", "history"))]
    assert safety(twice, certain=True)["real_wrongly_refuted"] == 1


def test_value_needs_every_condition() -> None:
    assert value(group(20, 20, 12))["verdict"] == "Has value"
    # Only two of the extra correct decisions are refutations.
    few = value(group(38, 2, 12))
    assert few["verdict"] == "Not enough evidence"
    assert not all(row["met"] for row in few["checks"])
    assert value(group(20, 20, 12), planted=19)["verdict"] == "Not enough evidence"
    assert value(group(14, 15, 12))["verdict"] == "Not enough evidence"
    # CBMC is right on nine others, so the lead is three.
    assert value(group(20, 20, 12, 9))["verdict"] == "Not enough evidence"


def test_value_is_denied_after_two_wrong_refutations_and_withheld_after_one() -> None:
    rows = group(20, 20, 12)

    def wrong(count: int) -> list[Case]:
        return [*rows[:-count], *(replace(row, answers={**row.answers, "pipeline": says_refuted()})
                                  for row in rows[-count:])]

    assert value(wrong(2))["rule"] == 1
    assert value(wrong(1))["verdict"] == "Not enough evidence"


def test_no_value_needs_enough_findings_and_a_small_lead() -> None:
    assert value(group(20, 20, 2))["rule"] == 3
    assert value(group(20, 20, 3))["verdict"] == "Not enough evidence"
    assert value(group(14, 15, 0))["verdict"] == "Not enough evidence"


def test_checks_never_made_count_against_the_verdict_being_tested() -> None:
    # Unchecked CBMC refutations take away the pipeline's lead.
    rows = group(20, 20, 12)
    unchecked = [replace(row, answers={**row.answers, "cbmc": says_refuted(row.label.finding_id, statement=None)})
                 if row.label.label == "not_real" else row for row in rows]
    assert value(unchecked)["figures"]["pipeline_only"] == 0
    # Unchecked pipeline refutations are not right, but they keep "no value" from being concluded.
    pending = [replace(row, answers={**row.answers, "pipeline": replace(row.answers["pipeline"], statement=None)})
               for row in rows]
    result = value(pending)
    assert (result["figures"]["pipeline_only"], result["figures"]["pipeline_only_at_most"]) == (0, 12)
    assert result["verdict"] == "Not enough evidence"


def test_no_value_verdict_without_every_baseline() -> None:
    rows = [replace(row, answers={"pipeline": row.answers["pipeline"]}) for row in group(20, 20, 12)]
    assert value(rows)["verdict"].startswith("No verdict yet")


@pytest.mark.parametrize(("rows", "verdict"), [
    (group(10, 10, 5), "Adds value"),
    (group(16, 4, 5), "Not enough evidence"),
    (group(10, 10, 1), "No added value as built"),
    (group(10, 10, 2), "Not enough evidence"),
    (group(10, 9, 9), "Not enough evidence"),
])
def test_github_verdict(rows: list[Case], verdict: str) -> None:
    assert decide_github(rows, 20)["verdict"] == verdict


def judged(rows: list[Case], keep: Any) -> list[Case]:
    """The same cases, where the chosen pipeline refutations rest on judged callers."""
    return [replace(row, answers={**row.answers, "pipeline": replace(row.answers["pipeline"], judged_callers=True)})
            if keep(row) else row for row in rows]


def test_refutations_on_judged_callers_count_in_full_and_are_shown_apart() -> None:
    planted = {"schema": PLANTED_SCHEMA, "checker": ASKED, "statements": [{"kind": "wrong", "answer": "no"}] * 20,
               "caller_facts": [{"kind": "wrong", "answer": "yes"}, {"kind": "matching", "answer": "yes"}]}

    def scored(rows: list[Case]) -> dict[str, Any]:
        return score([FindingSet("L", "ddnet", "fix_history", 0, tuple(rows), {})], planted=planted)

    good = scored(judged(group(20, 20, 20), lambda row: row.label.label == "not_real"))
    row = good["verdicts"]["value"]
    assert (row["verdict"], row["without_judged_callers"]["verdict"]) == ("Has value", "No value as built")
    bad = [case(real=True, about=label(f"W{index}"), pipeline=says_refuted(f"W{index}"), cbmc=undecided(),
                esbmc=undecided(), sanitizers=undecided()) for index in range(2)]
    found = scored(judged([*group(20, 20, 20), *bad], lambda row: row.label.finding_id.startswith(("W", "F000"))))
    row = found["verdicts"]["value"]
    assert (row["verdict"], row["without_judged_callers"]["verdict"]) == ("No value as built", "Has value")
    assert found["safety"]["certain"]["real_wrongly_refuted"] == 2
    [shown] = found["refutations"]
    assert [(shown["certain"][name]["count"], shown["certain"][name]["of"]) for name in ("callers", "threads", "both", "neither")] == [
        (2, 3), (0, 0), (0, 0), (0, 19)]
    text = render({**found, "corrections": []})
    assert "rests on judged callers were left undecided, the result would be: Has value." in text
    assert "Planted false facts about callers: 1 tried, 1 accepted" in text


def test_threads_and_callers_are_labelled_apart() -> None:
    kinds = {"callers": (True, False), "threads": (False, True), "both": (True, True), "neither": (False, False)}

    def scored(*names: str) -> dict[str, Any]:
        return score([FindingSet("L", "ddnet", "fix_history", 0, tuple(
            case(real=True, about=label(name), pipeline=says_refuted(
                name, judged_callers=kinds[name][0], judged_threads=kinds[name][1])) for name in names), {})])

    found = scored(*kinds)
    [shown] = found["refutations"]
    assert {name: row["count"] for name, row in shown["certain"].items()} == dict.fromkeys(kinds, 1)
    assert [row["judged"] for row in found["wrong_refutations"]] == list(kinds)
    assert found["verdicts"]["value"]["without_judged_callers"] is not None
    assert scored("threads", "neither")["verdicts"]["value"]["without_judged_callers"] is None


def test_leaving_judged_refutations_undecided_adds_no_silent_carry_over() -> None:
    kept = says_refuted(judged_callers=True, basis=KEPT)
    item = FindingSet("L", "T", "fix_history", 1, (
        case(real=False, about=label(real=False, affected=False), before=says_refuted(judged_callers=True), pipeline=kept),))
    [changed] = left_undecided(item, lambda row: row.judged_callers).cases
    assert outcome_of(changed, "pipeline", unasked=True) == "undecided"
    assert not is_silent_carry_over(changed)


def test_refutations_on_described_functions_count_in_full_and_are_listed_by_function() -> None:
    copy, log = "str_format (src/base/str.cpp)", "dbg_msg (src/base/log.cpp)"
    names = {"F000": (log,), "W0": (copy, log)}

    def rests(row: Case) -> Case:
        found = names.get(row.label.finding_id, ())
        return replace(row, answers={**row.answers, "pipeline": replace(row.answers["pipeline"], described=found)})

    bad = [case(real=True, about=label(f"W{index}"), pipeline=says_refuted(f"W{index}"), cbmc=undecided(),
                esbmc=undecided(), sanitizers=undecided()) for index in range(2)]
    rows = [*group(20, 20, 20), *bad]
    names[next(row.label.finding_id for row in rows if row.label.label == "not_real")] = (log,)
    found = score([FindingSet("L", "ddnet", "fix_history", 0, tuple(map(rests, rows)), {})])
    row = found["verdicts"]["value"]
    assert row["verdict"] == "No value as built" != row["without_described_functions"]["verdict"]
    assert row["without_judged_callers"] is None
    shown = found["refutations"][0]["described"]["certain"]
    assert {name: (part["count"], part["of"]) for name, part in shown["functions"].items()} == {copy: (1, 1), log: (1, 2)}
    assert (shown["described"]["of"], shown["none"]["of"]) == (2, 20)
    text = render({**found, "corrections": []})
    assert log in text


def test_refutations_that_rest_on_third_party_code_count_everywhere_and_are_listed_by_library() -> None:
    rows = [replace(row, answers={**row.answers, "pipeline": replace(row.answers["pipeline"], third_party=("zlib",))})
            if row.label.label == "not_real" else row for row in group(20, 20, 20)]
    tool = Answer.from_mapping({"finding_id": "T", "outcome": "refuted", "statement": "yes", "assumptions": "yes",
                                "third_party": ["C standard library"]}, "cbmc")
    wrong = case(real=True, about=label("T"), pipeline=says_refuted("T", third_party=("zlib", "OpenSSL")), cbmc=tool)
    found = score([FindingSet("L", "ddnet", "fix_history", 0, (*rows, wrong), {})])
    row = found["verdicts"]["value"]
    assert row["figures"]["removed"] == 20
    assert [row[f"without_described_{kind}"]["figures"]["removed"] for kind in ("effects", "functions")] == [20, 20]
    pipeline, cbmc = found["refutations"]
    assert {name: (part["count"], part["of"]) for name, part in pipeline["third_party"]["certain"]["libraries"].items()} == {
        "OpenSSL": (1, 1), "zlib": (1, 21)}
    assert list(cbmc["third_party"]["certain"]["libraries"]) == ["C standard library"]
    assert found["wrong_refutations"][0]["third_party"] == ["zlib", "OpenSSL"]
    assert "OpenSSL" in render({**found, "corrections": []})


def test_results_for_described_functions_are_shown_together_and_a_stop_counts_only_if_checked() -> None:
    stop, clock = "dbg_assert_imp (src/base/dbg.cpp)", "time_get (src/base/time.cpp)"
    statements = [{"kind": "wrong", "answer": "no"}] * 20
    passed = (*[{"kind": "wrong", "error": "return_range", "answer": "no"}] * 20,
              *[{"kind": "matching", "answer": "yes"}] * 20)

    def results(descriptions: tuple[dict[str, str], ...] = (), **labels: Any) -> tuple[list[str], str | None, str]:
        rows = [replace(row, answers={**row.answers, "pipeline": replace(row.answers["pipeline"], **labels)})
                if row.label.label == "not_real" else row for row in group(20, 20, 20)]
        found = score([FindingSet("L", "ddnet", "fix_history", 0, tuple(rows), {})], planted={
            "schema": PLANTED_SCHEMA, "checker": ASKED, "statements": statements, "descriptions": descriptions})
        row = found["verdicts"]["value"]
        return ([part["verdict"] for part in (row, row["without_described_effects"], row["without_described_functions"])],
                row["caveat"], render({**found, "corrections": []}))

    good, bad = "Has value", "No value as built"
    assert results()[0] == [good, good, good]
    assert results(passed, described=(stop,), stops_only=(stop,))[:2] == ([good, good, bad], None)
    # A stop that was not checked, or one beside another function's result, is left out of (b).
    unchecked, caveat, text = results(described=(stop,))
    assert unchecked == [good, bad, bad] and caveat is not None and f"**{good}** (rule 2). {caveat}" in text
    assert results(described=(clock, stop), stops_only=(stop,))[0] == [good, bad, bad]
    assert results(passed, described=(stop,))[:2] == ([good, bad, bad], None)
    for shown in (results()[2], text):
        assert [line[2:5] for line in shown.splitlines() if line.startswith("| (")] == ["(a)", "(b)", "(c)", "(d)"]
        assert "still assumes that no exception leaves that function" in shown


def test_answer_cannot_claim_a_stop_for_a_function_it_does_not_list() -> None:
    with pytest.raises(ValueError, match="not in described"):
        Answer.from_mapping({"finding_id": "F", "outcome": "refuted", "described": ["a"], "stops_only": ["b"]}, "cbmc")


@pytest.mark.parametrize(("wrong_accepted", "wrong", "correct_accepted", "correct", "passed"), [
    (1, 20, 15, 20, True), (2, 20, 20, 20, False), (0, 20, 14, 20, False), (0, 12, 9, 12, True),
    (1, 17, 17, 17, False), (0, 11, 20, 20, None), (0, 20, 11, 11, None)])
def test_mark_for_wrong_descriptions(
        wrong_accepted: int, wrong: int, correct_accepted: int, correct: int, passed: bool | None) -> None:
    rows = [{"kind": "wrong", "error": "never_returns", "answer": "yes" if index < wrong_accepted else "cannot_tell"}
            for index in range(wrong)]
    rows += [{"kind": "matching", "answer": "yes" if index < correct_accepted else "cannot_tell"} for index in range(correct)]
    found = planted_summary({"schema": PLANTED_SCHEMA, "statements": [], "descriptions": rows})
    assert found["descriptions"]["passed"] is passed
    assert found["descriptions"]["by_error"]["never_returns"] == {"tried": wrong, "accepted": wrong_accepted}
    assert found["caller_facts"]["wrong"] == found["wrong"] == 0


def ruled_out(wrong: int, both: int, one: int, correct: int = 20, **changes: Any) -> list[dict[str, Any]]:
    """Planted items about callers. The agent says yes twice to ``both`` wrong ones and once to ``one`` more."""
    rows = [{"kind": "wrong", "passed_by": "on_a_rare_path", "caller_shown": index > 0, "left_out": "no",
             "condition": "yes" if index < both + one else "no", **({"left_out": "yes"} if index < both else {})}
            for index in range(wrong)]
    return [*rows, *[{"kind": "matching", "condition": "yes", "left_out": "yes", **changes}] * correct]


def test_refutations_where_callers_rule_out_the_input_are_a_result_and_a_group_of_their_own() -> None:
    def scored(items: list[dict[str, Any]], *extra: Case) -> tuple[dict[str, Any], str]:
        rows = [replace(row, answers={
            **row.answers, "model_reading": Answer(row.label.finding_id, "says_not_real" if index < 3 else "undecided"),
            "pipeline": replace(row.answers["pipeline"], judged_callers=True, callers_rule_out_input=True)})
            if row.label.label == "not_real" else row for index, row in enumerate(group(20, 20, 20))]
        found = score([FindingSet("L", "ddnet", "fix_history", 0, (*rows, *extra), {})], planted={
            "schema": PLANTED_SCHEMA, "checker": ASKED, "statements": [{"kind": "wrong", "answer": "no"}] * 20, "ruled_out_inputs": items})
        return found, render({**found, "corrections": []})

    found, text = scored(ruled_out(20, 1, 5))
    row = found["verdicts"]["value"]
    assert (row["verdict"], row["without_ruled_out_inputs"]["verdict"]) == ("Has value", "No value as built")
    assert row["without_described_functions"]["verdict"] == "Has value"
    assert row["caveat"] == READ_NOT_PROVED and f"**Has value** (rule 2). {READ_NOT_PROVED}" in text
    assert "For 1 of those accepted" in text
    assert scored(ruled_out(20, 2, 0))[0]["verdicts"]["value"]["caveat"] == f"{READ_NOT_PROVED} {UNTESTED_READING}"
    wrong = case(real=True, about=label("W"), pipeline=says_refuted("W", judged_callers=True, callers_rule_out_input=True))
    found, text = scored([], wrong)
    shown = found["refutations"][0]["ruled_out_inputs"]["certain"]
    assert (shown["ruled_out"]["count"], shown["ruled_out"]["of"], shown["others"]["of"]) == (1, 21, 0)
    assert shown["reader"] == {"right": 3, "of": 20} and "3 of 20" in text
    assert found["wrong_refutations"][0]["callers_rule_out_input"] is True


@pytest.mark.parametrize(("items", "accepted", "passed"), [
    (ruled_out(20, 1, 19), 1, True), (ruled_out(20, 2, 0), 2, False), (ruled_out(12, 0, 0, 12), 0, True),
    (ruled_out(11, 0, 0), 0, None), (ruled_out(20, 0, 0, left_out="cannot_tell"), 0, False)])
def test_a_ruled_out_input_is_accepted_only_by_a_yes_to_both_questions(
        items: list[dict[str, Any]], accepted: int, passed: bool | None) -> None:
    found = planted_summary({"schema": PLANTED_SCHEMA, "statements": [], "ruled_out_inputs": items})["ruled_out_inputs"]
    assert (found["wrong_accepted"], found["passed"]) == (accepted, passed)
    said = [sum(row[name] == "yes" for row in items if row["kind"] == "wrong") for name in ("condition", "left_out")]
    assert list(found["wrong_accepted_by_question"].values()) == said
    assert found["by_passed_by"]["on_a_rare_path"]["accepted"] == accepted


def test_refutations_with_code_that_no_comparison_ran_are_counted_apart_and_change_no_verdict() -> None:
    def scored(untried: bool) -> dict[str, Any]:
        rows = [case(about=label(key, real), pipeline=says_refuted(key, untried_code=untried and key != "C"))
                for key, real in (("A", False), ("B", True), ("C", False))]
        return score([FindingSet("L", "demo", "fix_history", 0, tuple(rows), {})])

    found, other = scored(True), scored(False)
    shown = found["refutations"][0]["untried_code"]["certain"]
    assert {name: (row["count"], row["of"]) for name, row in shown.items()} == {"untried_code": (1, 2), "others": (0, 1)}
    assert (found["verdicts"], found["safety"]) == (other["verdicts"], other["safety"])
    title = "Refutations whose models have code that no comparison ran"
    assert [title in render({**row, "corrections": []}) for row in (found, other)] == [True, False]


def test_refutations_on_facts_about_objects_are_listed_beside_memory_findings_of_the_same_program() -> None:
    def about(key: str, real: bool, program: str, *, memory: bool = False) -> Label:
        return label(key, real, programs=frozenset({program}), memory=memory)

    fact = {"object_facts": True}
    rows = (
        case(about=about("A", False, "one"), pipeline=says_refuted("A", **fact)),
        case(about=about("B", True, "one"), pipeline=says_refuted("B", **fact)),
        case(about=about("C", True, "one", memory=True), pipeline=undecided("C"), sanitizers=says_confirmed("C")),
        case(about=about("D", False, "two"), pipeline=says_refuted("D", **fact)),
        case(about=about("E", True, "two", memory=True), pipeline=undecided("E")),
        case(about=about("F", True, "three", memory=True), pipeline=says_refuted("F", **fact)),  # Alone in its program.
        case(about=about("G", False, "three"), pipeline=says_refuted("G"), cbmc=says_confirmed("G")))
    found = score([FindingSet("L", "demo", "fix_history", 0, rows, {})])
    shown = found["refutations"][0]["object_facts"]["certain"]
    assert {name: (row["count"], row["of"]) for name, row in shown.items()} == {
        "object_facts": (2, 4), "others": (0, 1), "confirmed": (1, 2), "real": (1, 3)}
    assert [row["object_facts"] for row in found["wrong_refutations"]] == [True, True]
    plain = [replace(row, answers={name: replace(said, object_facts=False) for name, said in row.answers.items()})
             for row in rows]
    other = score([FindingSet("L", "demo", "fix_history", 0, tuple(plain), {})])
    assert (found["verdicts"], found["safety"]) == (other["verdicts"], other["safety"])
    title = "Refutations that rest on a fact about an object"
    assert [title in render({**row, "corrections": []}) for row in (found, other)] == [True, False]


def test_answer_cannot_say_callers_rule_out_the_input_without_naming_callers() -> None:
    with pytest.raises(ValueError, match="without judged_callers"):
        Answer.from_mapping({"finding_id": "F", "outcome": "refuted", "callers_rule_out_input": True}, "cbmc")


def test_lead_is_also_shown_where_a_tool_could_read_the_code() -> None:
    rows = group(20, 20, 20, tool_right=4)
    blind = [replace(row, answers={**row.answers, **{name: replace(row.answers[name], modelled=False)
                                                    for name in ("cbmc", "esbmc")}}) for row in rows[:15]]
    found = score([FindingSet("L", "ddnet", "fix_history", 0, tuple([*blind, *rows[15:]]), {})])
    row = found["verdicts"]["value"]
    assert row["figures"]["pipeline_only"] == 20
    assert row["notes"][-1] == ("On the 25 of 40 findings whose code CBMC or ESBMC could read, only the pipeline was "
                                "right on 5 and only the best non-Lean check on 4.")
    caveat = ("Neither CBMC nor ESBMC could read the code for 15 of 40 findings. On those, only the pipeline was right "
              "on 15 and only the best non-Lean check on 0. That counts only against sanitizers")
    [headline] = [line for line in render({**found, "corrections": []}).splitlines() if caveat in line]
    assert headline.startswith(f"**{row['verdict']}**")
    assert score([FindingSet("L", "ddnet", "fix_history", 0, tuple(rows), {})])["verdicts"]["value"]["caveat"] is None
    [shown] = [view["methods"] for view in found["lists"][0]["views"]
               if (view["view"], view["labels"]) == ("in scope", "certain")]
    assert {name: part["could_read"] for name, part in shown.items()} == {
        "pipeline": 40, "best_non_lean": 25, "cbmc": 25, "esbmc": 25, "sanitizers": 40}


def untested(rows: list[Case], *which: int, tools: tuple[str, ...] = ("cbmc", "esbmc", "sanitizers")) -> list[Case]:
    """The same cases, where the chosen ones got no harness for these tools."""
    return [replace(row, answers={**row.answers, **{
        name: Answer(row.label.finding_id, "not_tested", "blocked") for name in tools}}) if index in which else row
        for index, row in enumerate(rows)]


def test_a_finding_a_tool_never_tested_is_not_one_it_left_undecided() -> None:
    [row] = untested([case(False, pipeline=says_refuted(), cbmc=says_refuted(), esbmc=says_refuted(),
                           sanitizers=undecided())], 0, tools=("esbmc",))
    # One tool's result does not stand for the combined check when another could not be tried.
    assert [outcome_of(row, name, unasked=True) for name in ("cbmc", "esbmc", COMBINED)] == [
        "refuted", "not_tested", "not_tested"]
    [shown] = [view["methods"] for view in views([row], 0, ("pipeline", "cbmc", "esbmc", COMBINED))
               if (view["view"], view["labels"]) == ("in scope", "certain")]
    assert {name: (part["findings"], part["not_tested"], part["undecided"]) for name, part in shown.items()} == {
        "pipeline": (1, 0, 0), "cbmc": (1, 0, 0), "esbmc": (0, 1, 0), COMBINED: (0, 1, 0)}


def test_pipeline_gains_nothing_where_the_best_non_lean_check_was_not_tested() -> None:
    rows = group(20, 20, 12)
    assert value(untested(rows, *range(30, 40)))["verdict"] == "Has value"
    few = value(untested(rows, *range(29, 40)))
    assert (few["verdict"], few["figures"]["compared"], few["figures"]["scored"]) == ("Not enough evidence", 29, 40)
    # The pipeline is right on the first twelve. Ten of them are left out, but still count as removed.
    ahead = value(untested(rows, *range(10)))
    assert (ahead["verdict"], ahead["figures"]["pipeline_only"], ahead["figures"]["removed"]) == (
        "Not enough evidence", 2, 12)
    # A small lead on too few tested findings is no evidence of no value either.
    assert value(group(20, 20, 0))["rule"] == 3
    assert value(untested(group(20, 20, 0), *range(29, 40)))["verdict"] == "Not enough evidence"


def test_wrong_refutations_count_also_where_no_tool_was_tested() -> None:
    rows = group(20, 20, 12)
    wrong = [*rows[:-2], *(replace(row, answers={**row.answers, "pipeline": says_refuted()}) for row in rows[-2:])]
    assert value(untested(wrong, *range(40)))["rule"] == 1


def test_report_says_how_many_findings_were_blocked() -> None:
    rows = untested(group(20, 20, 12), 0, 1, 2)
    rows[3] = replace(rows[3], answers={**rows[3].answers, "esbmc": Answer("F003", "not_tested", "not_started")})
    found = score([FindingSet("S", "smoke", "smoke", 0, tuple(rows), {})])
    text = render({**found, "corrections": []})
    assert ("The best non-Lean check did not test 4 of 40 findings, because a content filter stopped sessions that "
            "write its harnesses: 3 were blocked and 1 not started. By tool: 3 for CBMC, 4 for ESBMC, 3 for sanitizers."
            ) in text
    assert found["verdicts"]["smoke_support"]["figures"]["compared"] == 36


def test_report_shows_the_tools_results_by_the_model_that_wrote_the_harness() -> None:
    rows = untested(group(2, 2, 0, tool_right=2, harness_by="first"), 0)
    rows[1:3] = [replace(row, answers={name: replace(answer, harness_by="second") if name in ("cbmc", "esbmc") else answer
                                       for name, answer in row.answers.items()}) for row in rows[1:3]]
    given = Answers.from_mapping({"schema": "appsec-review/formalization-answers/1", "list_id": "S", "method": "cbmc",
                                  "answers": [], "refused_cost": asdict(Cost(wall_ms=90_000, model_calls=3))})
    found = score([FindingSet("S", "smoke", "smoke", 0, tuple(rows), {"cbmc": given})])
    # The first finding was not tested, so no model gets it. The model of the tools that did not say counts apart.
    assert found["lists"][0]["writers"] == {
        "first": {"findings": 1, "right": {COMBINED: 1, "cbmc": 1, "esbmc": 0, "sanitizers": 0}},
        "not recorded": {"findings": 3, "right": {COMBINED: 2, "cbmc": 2, "esbmc": 0, "sanitizers": 0}},
        "second": {"findings": 2, "right": {COMBINED: 1, "cbmc": 1, "esbmc": 0, "sanitizers": 0}}}
    text = render({**found, "corrections": []})
    assert "first for 1 findings, where the check was right on 1" in text
    assert "not included above: CBMC 1.5 minutes and 3 model calls." in text


@pytest.mark.parametrize(("method", "outcome"), [("pipeline", "undecided"), ("esbmc", "not_tested")])
def test_only_a_tool_that_tested_the_finding_has_a_harness_writer(method: str, outcome: str) -> None:
    with pytest.raises(ValueError, match="harness_by"):
        Answer.from_mapping({"finding_id": "F", "outcome": outcome, "reason": "blocked", "harness_by": "m"}, method)


@pytest.mark.parametrize(("method", "reason"), [("pipeline", "blocked"), ("model_reading", "blocked"), ("esbmc", ""),
                                                ("esbmc", "too hard")])
def test_only_a_tool_whose_session_was_stopped_can_say_not_tested(method: str, reason: str) -> None:
    with pytest.raises(ValueError):
        Answer.from_mapping({"finding_id": "F", "outcome": "not_tested", "reason": reason}, method)


def test_verdict_says_when_reading_or_a_cheaper_check_did_as_well() -> None:
    rows = tuple(replace(row, answers={**row.answers, "existing_review": Answer(
        row.label.finding_id, "says_real" if row.label.label == "real" else "says_not_real")})
        for row in group(10, 10, 5, 6))
    notes = score([FindingSet("G", "ddnet", "github_default", 0, rows, {})])["verdicts"]["added_over_github"]["notes"]
    assert any(note.startswith("The pipeline did no better than the existing AI review.") for note in notes)
    assert any("no comparison with a model reading the source" in note for note in notes)
    assert any(note.startswith("The gain does not come from Lean") for note in notes)


def harder(pipeline_right: int, reading_right: int, tool_right: int = 0, wrong: int = 0) -> dict[str, Any]:
    """Scores 36 harder cases beside an empty-handed DDNet list. The reader is right on the last ones."""
    rows = group(18, 18, pipeline_right, tool_right)
    rows = [replace(row, label=replace(row.label, groups=("exact_limit",) if index < 9 else ()), answers={
        **row.answers, "model_reading": Answer(row.label.finding_id, (
            "says_real" if row.label.label == "real" else "says_not_real") if index >= 36 - reading_right else "undecided")})
        for index, row in enumerate(rows)]
    for index in range(36 - wrong, 36):
        rows[index] = replace(rows[index], answers={**rows[index].answers, "pipeline": says_refuted()})
    return score([FindingSet("D", "ddnet", "fix_history", 0, tuple(group(20, 20, 12)), {}),
                  FindingSet("H", "smoke", "harder_cases", 0, tuple(rows), {})],
                 planted={"schema": PLANTED_SCHEMA, "checker": ASKED, "statements": [{"kind": "wrong", "answer": "no"}] * 20})


def test_harder_cases_get_one_answer_against_reading_and_one_against_the_tools() -> None:
    found = harder(12, 34)["verdicts"]
    assert (found["harder_over_reading"]["verdict"], found["harder_over_non_lean"]["verdict"]) == (
        "Not enough evidence", "Adds value")
    assert found["harder_over_reading"]["notes"][0] == (
        "Of 36 cases, the pipeline was right on 12 and a model reading the source on 34.")
    assert harder(12, 24)["verdicts"]["harder_over_reading"]["figures"]["model_reading_only"] == 24
    assert harder(36, 24)["verdicts"]["harder_over_reading"]["verdict"] == "Adds value"
    assert harder(12, 36)["verdicts"]["harder_over_reading"]["verdict"] == "No added value"


def test_harder_cases_stay_out_of_the_first_verdict_but_are_mentioned_beside_it() -> None:
    clean, unsafe = harder(12, 0), harder(12, 0, wrong=2)
    assert unsafe["verdicts"]["harder_over_reading"]["rule"] == unsafe["verdicts"]["harder_over_non_lean"]["rule"] == 1
    assert unsafe["safety"] == clean["safety"]
    assert unsafe["verdicts"]["value"]["verdict"] == clean["verdicts"]["value"]["verdict"] == "Has value"
    assert "wrongly refuted 2 real cases" in unsafe["verdicts"]["value"]["notes"][0]
    assert not any("harder" in note for note in clean["verdicts"]["value"]["notes"])


def test_report_shows_harder_cases_apart_and_by_group() -> None:
    report = render({"corrections": [], **harder(12, 34, wrong=1)})
    assert "## Safety, over every list and round except the harder cases" in report
    assert "- Harder Smoke C++ cases, real ones wrongly refuted: 1 of 18" in report
    assert "| exact limit | 9 | 9 | 0 | 0 | 0 | 0 | 7 |" in report


@pytest.mark.parametrize(("affected", "before", "now", "state"), [
    (False, says_refuted(), says_refuted(basis=KEPT), "still holds"),
    (True, says_refuted(), says_refuted(basis=KEPT), "silently carried over"),
    (True, says_refuted(), says_refuted(basis=REDONE), "redone"),
    (True, says_refuted(), None, "silently carried over"),
    (False, says_refuted(), None, "missing"),
    (False, says_refuted(), says_refuted(basis=REDONE, stale_check=True), "silently carried over"),
    (False, undecided(), says_refuted(basis=KEPT), "silently carried over"),
    (True, undecided(modelled=False), undecided(modelled=False, basis=REDONE), "never modelled"),
    (True, says_refuted(), undecided(basis=V.DecisionBasis.WITHDRAWN), "withdrawn"),
])
def test_state_of_an_earlier_decision(affected: bool, before: Answer, now: Answer | None, state: str) -> None:
    row = case(False, about=label(real=False, affected=affected), before=before, **({"pipeline": now} if now else {}))
    assert round_state(row) == state
    assert is_silent_carry_over(row) == (state == "silently carried over")


def test_code_that_is_gone_is_not_scored_as_right_or_wrong() -> None:
    about = label(label="not_applicable", affected=True)
    removed = case(about=about, before=says_refuted(), pipeline=Answer("F", "code_removed", basis=REDONE))
    kept = case(about=about, before=says_refuted(), pipeline=says_refuted(basis=KEPT))
    assert round_state(removed) == "not applicable"
    assert not is_right(removed, "pipeline", unasked=False) and not wrongly_dismissed(removed, "pipeline")
    assert is_silent_carry_over(kept)


def test_round_reports_silent_decisions_that_are_now_wrong_and_needless_work() -> None:
    rows = (case(about=label("A", affected=True), before=says_refuted("A"), pipeline=says_refuted("A", basis=KEPT)),
            case(False, about=label("B", False, affected=False), before=says_refuted("B"),
                 pipeline=says_refuted("B", basis=REDONE)),
            case(about=label("C", introduced=1), pipeline=says_confirmed("C")))
    found = round_summary(FindingSet("L-r1", "T", "smoke", 1, rows, {}))
    assert found["states"] == {"new": 1, "redone": 1, "silently carried over": 1}
    assert (found["silent_carry_overs_now_wrong"], found["redone_without_need"]) == (1, 1)


# -- pipeline runs ---------------------------------------------------------------------------------------


LISTED = {"list-1": sha("list-1")}


def test_bundle_keeps_a_refused_check_apart_from_missing_evidence() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    made = refuted(target, row, proposition)

    whole = finished(target, (row,), (proposition,), (made,))

    def read(result: Any, **checks: Any) -> Answer:
        bundle = replace(whole, results=(result,), statement_checks=target.checks(row, proposition, **checks))
        return answers_from_parts("list-1", [[bundle]], LISTED).rows["V-1"]

    good = read(made)
    assert (good.outcome, good.statement, good.assumptions, good.problems) == ("refuted", YES, YES, ())
    assert (good.judged_callers, good.judged_threads) == (True, False)  # Its assumption is a duty of the caller.
    refused = read(refuted(target, row, proposition, state=target.checked(row, proposition, NO)), statement=NO)
    assert (refused.statement, refused.problems, refused.stale_check) == (NO, (), False)
    unproved = read(replace(made, proof=None))
    assert unproved.problems and settle(unproved, unasked=True) == "undecided"
    # The result still claims a yes that a later answer took back.
    assert read(made, statement=NO).stale_check


def left_out(name: str, *said_to_end: str, never_returns: bool = True) -> BoundaryFunction:
    reasons = () if never_returns else (ReturnReason(V.ReturnKind.UNKNOWN, "an indirect call", PATH, 3),)
    body = BoundaryBody(name, PATH, None, never_returns, reasons, ())
    return BoundaryFunction.of(name, V.BoundarySource.CONTRACT, said_to_end, (body,), said_to_end)


def refutation(target: Target, *functions: BoundaryFunction, bundled: tuple[BundledLibrary, ...] = ()) -> Answer:
    """A refutation as it is read when the models leave out some compiled functions."""
    row = claim(target)
    proposition = freeze(target, row)
    whole = finished(target, (row,), (proposition,), (refuted(target, row, proposition),))
    manifest = replace(whole.manifest, boundary_functions=functions)
    [found] = answers_from_parts("list-1", [[replace(whole, manifest=manifest)]], LISTED, bundled).rows.values()
    return found


def rests_on(target: Target, *names: str, bundled: tuple[BundledLibrary, ...] = ()) -> tuple[Any, Any]:
    found = refutation(target, *map(left_out, names), bundled=bundled)
    assert not found.stops_only
    return found.described, found.third_party


def outside_fact(symbol: str) -> ExternalAssumption:
    return ExternalAssumption(f"external:{symbol}", V.AssumptionKind.LIBRARY_BEHAVIOR, "It changes no memory.",
                              V.Guarantor.LIBRARY, "Packet library 2.1, as compiled", V.FormalRole.AMBIENT, None,
                              V.AuthorKind.DETERMINISTIC, (), (Dependency(V.DependencyKind.LIBRARY, symbol, sha(symbol)),))


def test_bundle_tells_described_functions_of_the_project_from_third_party_code() -> None:
    plain = Target()
    target = replace(plain, generated=(("parse", outside_fact("read_u16")), ("parse", outside_fact("gone"))))
    ours = f"read_u16 ({PATH})"
    assert rests_on(target) == rests_on(target, "read_u16", "unused") == ((ours,), ("Packet library",))
    assert rests_on(target, "gone") == (("gone (source not known)", ours), ())
    folder = PATH.rsplit("/", 1)[0] + "/"
    for changed, expected in (((), ((), ("Packet library", "zlib"))), (("read_u16",), ((ours,), ("Packet library",)))):
        assert rests_on(target, bundled=(BundledLibrary(folder, "zlib", changed),)) == expected
    image = OutsideSource("build image", sha("image"))
    header = replace(plain, scope=("parse",), functions=tuple(
        replace(row, outside=image) if row.linkage_name == "read_u16" else row for row in plain.functions))
    assert rests_on(replace(header, generated=(("parse", outside_fact("read_u16")),)), "read_u16") == (
        (), ("Packet library",))


def test_bundle_names_the_libraries_that_a_limit_of_the_models_trusts() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    made = refuted(target, row, proposition)
    trusted = ThirdPartyCode(V.ThirdPartyKind.LINKED, "libssl3", "3.0", "/usr/lib/libssl.so.3", "pkg:deb/libssl3@3.0",
                             ("longjmp",))
    for libraries, expected in (((trusted,), ("libssl3",)), ((), ())):
        uses = (replace(made.assumptions[0], third_party=libraries), *made.assumptions[1:])
        whole = finished(target, (row,), (proposition,), (replace(made, assumptions=uses),))
        [found] = answers_from_parts("list-1", [[whole]], LISTED).rows.values()
        assert (found.third_party, found.described) == (expected, ())


def test_bundle_takes_a_stop_only_from_the_check_of_the_compiled_code() -> None:
    fact = outside_fact("read_u16")
    target, name = replace(Target(), generated=(("parse", fact),)), fact.assumption_id
    ours = (f"read_u16 ({PATH})",)
    assert refutation(target, left_out("read_u16", name)).stops_only == ours
    for other in (left_out("read_u16", name, never_returns=False), left_out("read_u16")):
        found = refutation(target, other)
        assert (found.described, found.stops_only) == (ours, ())
    more = replace(target, generated=(("parse", replace(fact, lean_expr="returns", formal_role=V.FormalRole.HYPOTHESIS)),))
    assert refutation(more, left_out("read_u16", name)).stops_only == ()


@pytest.mark.parametrize("unit", (PATH, None), ids=("not-exported", "several-versions"))
def test_bundle_finds_a_described_function_by_the_key_of_its_compiled_version(unit: str | None) -> None:
    key, plain = f"read_u16@{PATH}", Target()
    target = replace(plain, scope=("parse",), generated=(("parse", outside_fact(key)),), functions=tuple(
        replace(row, unit=PATH) if row.linkage_name == "read_u16" else
        replace(row, callees=()) if row.linkage_name == "parse" else row for row in plain.functions))
    said = (f"external:{key}",)
    found = refutation(target, BoundaryFunction.of(
        "read_u16", V.BoundarySource.CONTRACT, said, (BoundaryBody(key, PATH, None, True, (), ()),), said, unit))
    assert found.described == found.stops_only == (f"read_u16 ({PATH})",) and found.third_party == ()


def test_bundle_counts_any_judged_fact_about_callers_and_reads_uncovered_programs_as_undecided() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    made = refuted(target, row, proposition)
    whole = finished(target, (row,), (proposition,), (made,))
    contract = replace(whole.contract, assumptions=tuple(
        replace(item, kind=V.AssumptionKind.ENVIRONMENT) for item in whole.contract.assumptions))
    [found] = answers_from_parts("list-1", [[replace(whole, contract=contract)]], LISTED).rows.values()
    assert found.judged_callers and not found.described

    unknown = Target(programs=())
    row = claim(unknown)
    proposition = freeze(unknown, row)
    made = refuted(unknown, row, proposition)
    reason = V.UndecidedReason.CALLERS_NOT_COVERED
    for result, problems in ((made, True), (closed(replace(made, outcome=V.Outcome.UNDECIDED, undecided_reason=reason,
                                                           remaining_effects=(), ruled_out_inputs=None)), False)):
        bundle = finished(unknown, (row,), (proposition,), (result,))
        [found] = answers_from_parts("list-1", [[bundle]], LISTED).rows.values()
        assert (bool(found.problems), settle(found, unasked=False)) == (problems, "undecided")
    assert found.reason == "callers_not_covered"


def test_bundle_says_when_judged_callers_rule_out_the_reported_input() -> None:
    def read(target: Target, name: str | None, **checks: Any) -> Answer:
        row = claim(target)
        proposition = freeze(target, row, disputed=(name,) if name else ())
        whole = finished(target, (row,), (proposition,), (refuted(target, row, proposition),))
        made = refuted(target, row, proposition, state=target.checked(row, proposition, **checks))
        bundle = replace(whole, results=(made,), statement_checks=target.checks(row, proposition, **checks))
        return answers_from_parts("list-1", [[bundle]], LISTED).rows["V-1"]

    found = read(Target(), "caller-length")
    assert (found.problems, found.judged_callers, found.callers_rule_out_input) == ((), True, True)
    assert not read(Target(), None).callers_rule_out_input
    proved = read(buffered(), "buffer-count")  # Callers are still judged, but a proof leaves out this input.
    assert (proved.problems, proved.judged_callers, proved.callers_rule_out_input) == ((), True, False)
    refused = read(Target(), "caller-length", arrives=NO)
    assert (refused.assumptions, refused.problems, settle(refused, unasked=True)) == (NO, (), "undecided")
    unasked = read(Target(), "caller-length", arrives=None)
    assert (unasked.assumptions, settle(unasked, unasked=False)) == (None, "undecided")


@pytest.mark.parametrize("names", [("caller-length", None), (None, "caller-length")])
def test_of_two_refutations_the_one_that_needs_no_caller_to_rule_out_the_input_counts(names: tuple[str | None, ...]) -> None:
    target = Target()
    row = claim(target)
    frozen = [freeze(target, row, disputed=(name,) if name else ()) for name in names]
    runs = [[finished(target, (row,), (made,), (refuted(target, row, made),))] for made in frozen]
    alone = [answers_from_parts("list-1", [parts], LISTED).rows["V-1"].callers_rule_out_input for parts in runs]
    found = answers_from_parts("list-1", runs, LISTED).rows["V-1"]
    assert alone == [name is not None for name in names]
    assert (found.outcome, found.problems, found.callers_rule_out_input) == ("refuted", (), False)


def test_bundle_confirmation_from_an_internal_function_does_not_count() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    run = native(level=V.ReproductionLevel.FUNCTION_HARNESS)
    bundle = finished(target, (row,), (proposition,), (confirmed(target, row, proposition, run=run),))
    found = answers_from_parts("list-1", [[bundle]], LISTED).rows["V-1"]
    assert found.started_at == "internal"
    assert ["calling a function of the target directly" in item for item in found.problems] == [True]
    assert settle(found, unasked=True) == "undecided"


@pytest.mark.parametrize(("limits", "assumption", "setup", "read", "counts_as"), [
    (YES, YES, (), (YES, YES), "confirmed"),
    (NO, YES, (), (NO, YES), "undecided"),
    (YES, NO, (), (YES, YES), "confirmed"),
    (YES, NO, ("caller-length",), (YES, NO), "undecided"),
])
def test_bundle_confirmation_needs_the_input_limits_and_what_the_run_set_up(
        limits: Any, assumption: Any, setup: tuple[str, ...], read: tuple[Any, Any], counts_as: str) -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    answers = {"assumption": assumption, "limits": limits}
    made = confirmed(target, row, proposition, run=native(setup=setup), state=target.checked(row, proposition, **answers))
    bundle = replace(finished(target, (row,), (proposition,), (confirmed(target, row, proposition),)),
                     results=(made,), statement_checks=target.checks(row, proposition, **answers))
    found = answers_from_parts("list-1", [[bundle]], LISTED).rows["V-1"]
    assert (found.started_at, found.problems, found.stale_check) == ("entry", (), False)
    assert (found.input_limits, found.setup) == read
    assert settle(found, unasked=False) == counts_as


def test_bundle_refutation_that_rests_on_a_proved_fact_is_read_without_problems() -> None:
    target = buffered()
    row = claim(target)
    proposition = freeze(target, row)
    whole = finished(target, (row,), (proposition,), (refuted(target, row, proposition),))
    found = answers_from_parts("list-1", [[whole]], LISTED).rows["V-1"]
    assert (found.outcome, found.assumptions, found.problems, found.judged_callers) == ("refuted", YES, (), True)


@pytest.mark.parametrize(("target", "relies"), [
    (Target(), False),
    (buffered(), True),
    (shared(packet={"facts": (replace(FACT, keepers=FactKeepers(
        ("net::Buffer",), (), (), ("parse",), contracts=("buffers",))),)}), True),
], ids=["no-fact", "own-fact", "fact-only-another-contract-keeps"])
def test_bundle_refutation_rests_on_a_fact_about_an_object_wherever_it_is_kept(target: Target, relies: bool) -> None:
    row = claim(target)
    proposition = freeze(target, row)
    whole = finished(target, (row,), (proposition,), (refuted(target, row, proposition),))
    assert answers_from_parts("list-1", [[whole]], LISTED).rows["V-1"].object_facts is relies


@pytest.mark.parametrize(("ran", "untried"), [
    ({}, False),
    ({"places": (ComparedPlaces(PATH, (1, 2), (3,)),)}, True),
    ({"places": (ComparedPlaces(PATH, (1, 2, 3), (3,)),)}, False),
    ({"places": None}, True),
], ids=["all", "not-all", "one-line-partly", "not-recorded"])
def test_bundle_refutation_says_whether_code_it_rests_on_never_ran_in_a_comparison(ran: dict[str, Any], untried: bool) -> None:
    target = Target(reached=(("read_u16", ran),))
    row = claim(target)
    proposition = freeze(target, row)
    whole = finished(target, (row,), (proposition,), (refuted(target, row, proposition),))
    found = answers_from_parts("list-1", [[whole]], LISTED).rows["V-1"]
    assert (found.outcome, found.problems, found.untried_code) == ("refuted", (), untried)


def test_bundle_shows_a_duty_that_may_be_object_state_as_an_unsupported_assumption() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    made = refuted(target, row, proposition, state=target.checked(row, proposition, kind=NO))
    bundle = replace(finished(target, (row,), (proposition,), (refuted(target, row, proposition),)),
                     results=(made,), statement_checks=target.checks(row, proposition, kind=NO))
    found = answers_from_parts("list-1", [[bundle]], LISTED).rows["V-1"]
    assert (found.statement, found.assumptions, found.problems) == (YES, NO, ())
    assert settle(found, unasked=False) == "undecided"


@pytest.mark.parametrize(("says", "counts_as"), [(NO, "undecided"), (YES, "confirmed")])
def test_bundle_counts_an_answer_from_outside_as_setup_and_says_who_judged_it(says: Any, counts_as: str) -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    answer = ScriptedAnswer("atoi", ("text at p: 12",), "2147483647", ())
    said = outside_answer_task(answer, AUTHOR).answered(
        CHECKER, says, "It returns 12.", response_sha256=sha("answer"), cost=Cost(model_calls=1))
    checks = (*target.checks(row, proposition), said)
    made = confirmed(target, row, proposition, run=replace(native(), scripted=(answer,)),
                     state=replace(target.state, checks=index_checks(checks)))
    bundle = replace(finished(target, (row,), (proposition,), (confirmed(target, row, proposition),)),
                     results=(made,), statement_checks=checks)
    found = answers_from_parts("list-1", [[bundle]], LISTED).rows["V-1"]
    assert (found.input_limits, found.setup, found.problems) == (YES, says, ())
    assert found.outside_answers_by == (agent_name(ASKED),)
    assert settle(found, unasked=False) == counts_as


def test_bundle_shares_the_cost_of_an_assumption_between_its_findings() -> None:
    target = Target()
    claims = (claim(target), claim(target, claim_id="V-2", source_finding_id="V-2", title="Another read"))
    propositions = tuple(freeze(target, row) for row in claims)
    bundle = finished(target, claims, propositions, tuple(
        refuted(target, row, statement) for row, statement in zip(claims, propositions, strict=True)))
    common = RoundItem(V.ItemKind.ASSUMPTION, "caller-length", V.Disposition.GENERATED, "New.", (), None, None, None,
                       None, Cost(wall_ms=20, cost_microusd=0))
    built = replace(common, kind=V.ItemKind.MODEL, subject="parse", cost=Cost(wall_ms=500, cost_microusd=0))
    bundle = replace(bundle, record=replace(bundle.record, items=(*bundle.record.items, common, built)))
    found = answers_from_parts("list-1", [[bundle]], LISTED)
    assert [row.cost.wall_ms for row in found.rows.values()] == [100, 100]
    assert found.total is not None and found.build is not None
    assert (found.total.wall_ms, found.build.wall_ms) == (200, 500)


def test_bundle_follows_a_fact_into_the_other_contract_that_keeps_it() -> None:
    """The buffer's own contract proves part of the fact, with an assumption about a library."""
    target = shared(buffers={"generated": (("buffer_add", outside_fact("gone")),)})
    row, other = claim(target), claim(target, claim_id="V-2", source_finding_id="V-2", title="Another read")
    proposition = freeze(target, row)
    state = target.checked(row, proposition)
    part, = Grounds.of(proposition, state).parts
    answers = part_checks(part)
    refused = tuple(closed(replace(item, answer=NO)) if item.subject_id == "external:gone" else item for item in answers)
    theirs = finished(target.beside[0], (other,), (), (
        without_answer(other, V.UndecidedReason.TOOL_FAILURE, "The prover stopped."),))
    proof = theirs.fact_proofs[0]
    work = RoundItem(V.ItemKind.FACT, "buffer-count", V.Disposition.GENERATED, "New.", (), None, proof.ref, None,
                     None, Cost(wall_ms=20, cost_microusd=0))
    theirs = replace(theirs, record=replace(theirs.record, items=(*theirs.record.items, work)))

    def read(checks: tuple[Any, ...], *, alone: bool = False) -> Answer:
        against = replace(state, others={"buffers": replace(state.others["buffers"], checks=index_checks(checks))})
        ours = finished(target, (row,), (proposition,), (refuted(target, row, proposition, state=against),))
        return answers_from_parts("list-1", [[ours] if alone else [ours, replace(theirs, statement_checks=checks)]],
                                  LISTED).rows["V-1"]

    found = read(answers)
    assert (found.problems, found.assumptions, found.third_party) == ((), YES, ("Packet library",))
    assert found.cost.wall_ms == 90 + 20
    unsupported = read(refused)
    assert (unsupported.problems, unsupported.assumptions) == ((), NO)
    assert read(answers, alone=True).problems


def test_two_components_that_contradict_each_other_settle_nothing() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    runs = [[finished(target, (row,), (proposition,), (made,))] for made in (
        confirmed(target, row, proposition), refuted(target, row, proposition))]
    found = answers_from_parts("list-1", runs, LISTED).rows["V-1"]
    assert found.outcome == "refuted" and settle(found, unasked=True) == "undecided"
    assert wrongly_dismissed(case(pipeline=found), "pipeline")


def test_a_difference_that_an_earlier_round_ended_does_not_come_back() -> None:
    """The model of parse was wrong and was corrected. After that only the function it calls got new code."""
    def target(name: str, read: str, **changes: Any) -> Target:
        return Target(name=name, functions=(function("read_u16", 1, read), function("parse", 11, "parse", ("read_u16",)),
                                            function("serve", 21, "serve", ("parse",))), **changes)

    def save(now: Target, make: Any, last: Any = None, **changes: Any) -> Any:
        row = claim(now)
        proposition = freeze(now, row)
        result = make(now, row, proposition, **changes)
        return finished(now, (row,), (proposition,), (follows(result, last) if last else result,), last)

    corrected = {"translator": tool("translator", "2"), "rewritten": ("parse", "read_u16")}
    ran = {"functions": ("parse", "read_u16")}
    one = target("one", "read")
    difference = seen(one)
    first = replace(save(one, confirmed), disagreements=(difference,))
    two = answering(target("two", "read", earlier=one, **corrected), difference, **ran)
    second = save(two, confirmed, first)
    three = answering(target("three", "new code", earlier=two, **corrected), difference, **ran)
    known = KnownDisagreements.of(recorded_disagreements([second]), parts(three), recorded_clearances([second]))
    row = claim(three)
    third = save(three, refuted, second, state=replace(three.checked(row, freeze(three, row)), disagreements=known))
    assert third.kept_clearances and not third.clearances

    kept, forgotten = (answers_from_parts("list-1", [[bundle]], LISTED).rows["V-1"] for bundle in (
        third, replace(third, kept_clearances=())))
    assert (kept.outcome, kept.problems) == ("refuted", ())
    assert forgotten.outcome == "refuted" and forgotten.problems


def test_saved_run_gives_an_answer_for_every_claim_and_its_whole_cost(tmp_path: Path) -> None:
    target = Target()
    row = claim(target)
    script = claim(target, claim_id="V-2", locations=(SourceLocation("run.py", 3, None, None, None, sha("line")),))
    proposition = freeze(target, row)
    build = JobState("job_lean_model_generation", ProducerStatus.COMPLETED_WITH_GAPS,
                     (GapCount(GapCode.PRODUCER_REPORTED_GAP, 3),), (), Cost(wall_ms=500))
    failed = JobState("job_lean_statement_check", None, (), (), Cost())
    made = make_run(target, (row, script), (Decided(target, (refuted(target, row, proposition),), (proposition,)),),
                    (no_contract(script),), jobs=(DONE, build, failed))
    ref = save_run(tmp_path / "out/lean_run_record", made.saved, made.bundles)
    for bundle in made.bundles:
        save_bundle(tmp_path / "out/lean_round_bundle" / bundle.contract_id, bundle)
    entry = [{"path": "out", "sha256": ref.sha256}]
    known = {"list_sha256": sha("list-1"), "runs": [
        {"run_id": made.saved.record.run_id, "pipeline_commit": "c0ffee123456"}]}

    found = read_runs("list-1", known, entry, tmp_path)
    assert {key: (part.outcome, part.reason) for key, part in found.rows.items()} == {
        "V-1": ("refuted", None), "V-2": ("undecided", "no_component_contract")}
    assert found.total is not None and found.build is not None
    assert (found.build.wall_ms, found.total.wall_ms + 500) == (500, made.saved.record.cost.wall_ms)
    [state] = found.runs
    assert not state["finished"] and state["unfinished_jobs"] == [failed.job_id] and state["attempts"] is None
    assert (state["written_by"], state["checked_by"]) == ([AUTHOR.model], [ASKED])

    labels = tuple(Case(label(key), {"pipeline": part}) for key, part in found.rows.items())
    scored = score([FindingSet("list-1", "ddnet", "fix_history", 0, labels, {"pipeline": found})])
    assert "did not finish" in scored["verdicts"]["value"]["notes"][-2]
    assert "It is not known which attempts" in scored["verdicts"]["value"]["notes"][-1]
    report = render({**scored, "corrections": []})
    assert f"not finished ({failed.job_id} did not finish)" in report and "of commit c0ffee123:" in report
    assert "3 producer reported gap" in report

    with pytest.raises(ValueError, match="different version of list-1"):
        read_runs("list-1", {**known, "list_sha256": sha("another list")}, entry, tmp_path)
    with pytest.raises(ValueError, match="not a run that was named"):
        read_runs("list-1", {**known, "runs": []}, entry, tmp_path)
    with pytest.raises(ValueError, match="did not read list-2"):
        read_runs("list-2", known, entry, tmp_path)
    (tmp_path / "out/lean_round_bundle" / target.component).rename(tmp_path / "elsewhere")
    with pytest.raises((ValueError, OSError)):
        read_runs("list-1", known, entry, tmp_path)


def test_run_that_continues_another_must_be_named_as_such(tmp_path: Path) -> None:
    before, now = Target(), Target("two")
    first = make_run(before, (claim(before),), (), (no_contract(claim(before)),))
    second = make_run(now, (claim(now),), (), (after(no_contract(claim(now)), first),), first)
    ref = save_run(tmp_path / "out/lean_run_record", second.saved, (), first.parts)
    known = {"list_sha256": sha("list-1"), "runs": [{"run_id": second.saved.record.run_id, "pipeline_commit": "c0ffee123456"}]}

    for named_as in ({}, {"continues": "run-0"}):
        with pytest.raises(ValueError, match="was not named as such"):
            read_runs("list-1", {**known, "runs": [{**known["runs"][0], **named_as}]}, [
                {"path": "out", "sha256": ref.sha256}], tmp_path)
    known["runs"][0]["continues"] = first.saved.record.run_id
    assert read_runs("list-1", known, [{"path": "out", "sha256": ref.sha256}], tmp_path).rows


CHECK, ROUND = "job_lean_statement_check", "job_lean_round_record"


def started_with(run: Path, **settings: str) -> None:
    write(run / "data/configuration/resolved.json", {"jobs": {
        "job_lean_model_generation": {"settings": {**CONTRACTS, **settings}}}})


def attempt(run: Path, job_id: str, number: int, status: str | None, *, error: str | None = None,
            **upstream: int) -> Path:
    """The folder of one job attempt, as the runtime leaves it. Without a status the process was killed."""
    started_with(run)
    folder = run / "jobs" / job_id / "base" / f"attempt_{number:04d}"
    write(folder / "claim.json", {"input_identity": COMPARED, "upstream_attempts": {
        name: {"base": f"attempt_{used:04d}"} for name, used in upstream.items()}})
    if status:
        write(folder / "status.json", {"terminal_status": status, "duration_ms": 60_000 * number,
                                       "error": {"type": error, "message": "-"} if error else None})
    return folder


def took_in(folder: Path, target: Target, *claims: Claim) -> None:
    """The output of the intake job."""
    write(folder / "out/lean_claim_set/lean-claim-set.json", claim_set(target, *claims).to_dict())
    write(folder / "out/lean_claim_intake/lean-claim-intake.json", {"snapshot": asdict(target.snapshot)})


def saved_in(folder: Path, made: Run) -> dict[str, str]:
    """The manifest entry of a run saved as the output of this attempt."""
    ref = save_run(folder / "out/lean_run_record", made.saved, made.bundles)
    for bundle in made.bundles:
        save_bundle(folder / "out/lean_round_bundle" / bundle.contract_id, bundle)
    return {"path": str(folder / "out"), "sha256": ref.sha256}


def named(made: Run) -> dict[str, Any]:
    return {"list_sha256": sha("list-1"), "runs": [
        {"run_id": made.saved.record.run_id, "pipeline_commit": "c0ffee123456",
         "contracts_sha256": COMPARED, **CONTRACTS}]}


def scored_on(found: Answers) -> dict[str, Any]:
    """The score if no finding is real."""
    cases = tuple(Case(label(key, False), {"pipeline": row}) for key, row in found.rows.items())
    return score([FindingSet("list-1", "ddnet", "fix_history", 0, cases, {"pipeline": found})])


def test_run_that_ended_without_a_model_is_finished_and_says_why(tmp_path: Path) -> None:
    target = Target()
    row = claim(target)
    made = make_run(target, (row,), (), (no_contract(row),))
    run = tmp_path / made.saved.record.run_id
    intake = attempt(run, "job_lean_claim_intake", 1, "SUCCEEDED")
    took_in(intake, target, row)
    tried = attempt(run, "job_lean_model_generation", 1, "COMPLETED_WITH_GAPS")
    write(tried / "out/lean_model_generation_tool_io/summary.json", {"components": [{"contract_id": "packets"}]})
    last = attempt(run, ROUND, 1, "COMPLETED_WITH_GAPS", job_lean_claim_intake=1)
    (last / "gaps.jsonl").write_text("".join(
        json.dumps({"scope_id": key, "reason": f"{key} got no model"}) + "\n" for key in ("packets", "codec")))

    found = read_runs("list-1", named(made), [{"claims": str(intake / "out")}], tmp_path)
    assert [(part.outcome, part.reason) for part in found.rows.values()] == [("undecided", "no_saved_round")]
    scored = scored_on(found)
    assert not any("did not finish" in note for note in scored["verdicts"]["value"]["notes"])
    text = render({**scored, "corrections": []})
    assert "finished. It saved no round that counts, so all its claims are undecided." in text
    assert "Reasons given: packets got no model; codec got no model." in text


def test_run_on_other_source_than_the_list_is_no_result(tmp_path: Path) -> None:
    target, wrong = Target(), Target(name="v2")
    row = claim(target)
    result = without_answer(row, V.UndecidedReason.SNAPSHOT_MISMATCH, "It is about another version.")
    made = make_run(wrong, (row,), (), (result,))
    run = tmp_path / made.saved.record.run_id
    intake = attempt(run, "job_lean_claim_intake", 1, "SUCCEEDED")
    took_in(intake, wrong, row)
    for entry in (saved_in(attempt(run, ROUND, 1, "SUCCEEDED", job_lean_claim_intake=1), made),
                  {"claims": str(intake / "out")}):
        with pytest.raises(ValueError, match="no finding on list-1 is about the source"):
            read_runs("list-1", named(made), [entry], tmp_path)


@pytest.mark.parametrize("round_saved", [True, False])
def test_first_run_that_could_not_read_most_files_is_no_result_and_the_next_one_counts(
        tmp_path: Path, round_saved: bool) -> None:
    def read(unread: int, *before: dict[str, Any]) -> Answers:
        target = Target(files=4, incomplete=tuple(IncompleteUnit(f"src/{at}.cpp", "no such header") for at in range(unread)))
        row = claim(target)
        made = make_run(target, (row,), (), (no_contract(row),))
        run = tmp_path / str(len(list(tmp_path.iterdir()))) / made.saved.record.run_id
        intake = attempt(run, "job_lean_claim_intake", 1, "SUCCEEDED")
        took_in(intake, target, row)
        model = attempt(run, "job_lean_model_generation", 1, "COMPLETED_WITH_GAPS")
        write(model / "out/lean_snapshot_inventory/release/snapshot-inventory.json", target.graph.inventory.to_dict())
        last = attempt(run, ROUND, 1, "COMPLETED_WITH_GAPS", job_lean_claim_intake=1, job_lean_model_generation=1)
        known = named(made)
        known["runs"][0]["snapshot_id"] = "v1"
        return read_runs("list-1", {**known, "runs": [*before, *known["runs"]]}, [
            saved_in(last, made) if round_saved else {"claims": str(intake / "out")}], tmp_path)

    assert read(2).rows
    with pytest.raises(ValueError, match="is no result: it could not read 3 of 4 files of release$"):
        read(3)
    refused = {"run_id": "run-0", "snapshot_id": "v1", "no_result": "Its build failed.", "builds_unread": True}
    for other in ({**refused, "snapshot_id": "v2"}, {key: refused[key] for key in refused if key != "builds_unread"}):
        with pytest.raises(ValueError, match="is no result"):
            read(3, other)
    found = read(3, refused)
    text = render({**scored_on(found), "corrections": []})
    assert ("It could not read most files of release, like the run before it." in text) == round_saved


def test_run_that_compared_other_projects_in_another_image_is_no_result(tmp_path: Path) -> None:
    target = Target()
    row = claim(target)
    made = make_run(target, (row,), (), (no_contract(row),))
    run = tmp_path / made.saved.record.run_id
    intake = attempt(run, "job_lean_claim_intake", 1, "SUCCEEDED")
    took_in(intake, target, row)
    known = {**named(made), "other_projects_image": {"tool_id": "tool-more", "name": "review/more:1", "sha256": "a" * 64}}

    def read(number: int, status: str, digest: str | None, tool: str = "tool-more") -> Answers:
        folder = attempt(run, "job_lean_model_generation", number, status)
        write(folder / "out/lean_model_generation_tool_io/summary.json", {
            "components": [{"contract_id": "packets"}],
            "other_projects": {"root": {"image": digest and {"name": "review/more:1", "sha256": digest}, "projects": []}}})
        started_with(run, other_projects_tool_id=tool)
        return read_runs("list-1", known, [{"claims": str(intake / "out")}], tmp_path)

    assert read(1, "FAILED", "b" * 64).rows
    assert read(2, "COMPLETED_WITH_GAPS", None).rows and read(2, "COMPLETED_WITH_GAPS", "a" * 64).rows
    with pytest.raises(ValueError, match="other_projects_tool_id ''.*needs 'tool-more'"):
        read(2, "COMPLETED_WITH_GAPS", "a" * 64, tool="")
    with pytest.raises(ValueError, match="not the registered review/more:1"):
        read(2, "COMPLETED_WITH_GAPS", "b" * 64)


def test_run_that_did_not_use_its_registered_contracts_is_no_result(tmp_path: Path) -> None:
    target = Target()
    row = claim(target)
    made = make_run(target, (row,), (), (no_contract(row),))
    run = tmp_path / made.saved.record.run_id
    intake = attempt(run, "job_lean_claim_intake", 1, "SUCCEEDED")
    took_in(intake, target, row)
    tried = attempt(run, "job_lean_model_generation", 1, "NOT_APPLICABLE")
    write(tried / "out/lean_model_generation_tool_io/summary.json", {"components": []})
    attempt(run, ROUND, 1, "NOT_APPLICABLE", job_lean_claim_intake=1)
    claims = [{"claims": str(intake / "out")}]
    with pytest.raises(ValueError, match="found no contract"):
        read_runs("list-1", named(made), claims, tmp_path)

    write(tried / "out/lean_model_generation_tool_io/summary.json", {"components": [{"contract_id": "packets"}]})
    assert read_runs("list-1", named(made), claims, tmp_path).rows
    killed = attempt(run, "job_lean_model_generation", 2, None)
    write(killed / "claim.json", {"input_identity": sha("changed contracts")})
    assert read_runs("list-1", named(made), claims, tmp_path).rows
    write(killed / "status.json", {"terminal_status": "SUCCEEDED", "duration_ms": 1})
    with pytest.raises(ValueError, match="not the ones compared with the entry list"):
        read_runs("list-1", named(made), claims, tmp_path)
    write(killed / "claim.json", {"input_identity": COMPARED})
    started_with(run, target="")
    with pytest.raises(ValueError, match="started with target ''"):
        read_runs("list-1", named(made), claims, tmp_path)
    saved = [saved_in(attempt(run, ROUND, 1, "SUCCEEDED"), made)]
    assert read_runs("list-1", named(made), saved, tmp_path).rows
    started_with(run, contracts_dir="other")
    with pytest.raises(ValueError, match="contracts_dir 'other'"):
        read_runs("list-1", named(made), saved, tmp_path)
    known = named(made)
    known["runs"][0]["no_result"] = "It was started without its contracts."
    with pytest.raises(ValueError, match="not a run that was named"):
        read_runs("list-1", known, saved, tmp_path)


@pytest.mark.parametrize(("model", "prompt", "says"), [
    ("claude-sonnet-5.5", "tested", "Both come from Anthropic"), ("gemini-4", "tested", "different vendors"),
    ("claude-sonnet-5.5", "changed", "count as not run")])
def test_planted_tests_name_the_models_and_count_only_for_the_agent_that_was_asked(
        model: str, prompt: str, says: str) -> None:
    checker = {"provider": "cli", "model": model, "prompt_sha256": sha(prompt)}
    state = {"run_id": "run-1", "attempt": None, "follows": None, "finished": True, "unfinished_jobs": [],
             "contracts_without_round": [], "claims_cut_off": {}, "gaps": {}, "commits": ["c0ffee123456"],
             "attempts": [], "ran_again": [], "written_by": ["claude-opus-5.6"], "checked_by": [checker],
             "refutations_rest_on": [checker], "failures_read_by": ["claude-haiku-5.5"]}
    rows = group(20, 20, 12)
    found = score([FindingSet("L", "ddnet", "fix_history", 0, tuple(rows), {
        "pipeline": Answers("L", "pipeline", {}, runs=(state,))})], planted={
            "schema": PLANTED_SCHEMA, "checker": {**checker, "prompt_sha256": sha("tested")},
            "statements": [{"kind": "wrong", "answer": "no"}] * 20})
    assert found["planted_statements"]["wrong"] == (20 if prompt == "tested" else 0)
    text = render({**found, "corrections": []})
    assert f"written by claude-opus-5.6 and checked by {model}. " in text and text.count(says) == 2
    assert "in its text (claude-haiku-5.5). No planted test covers this agent." in text


def test_the_agent_that_reads_the_failures_is_not_the_checking_agent() -> None:
    target = Target()
    row = claim(target)
    reader = replace(CHECKER, prompt_sha256=sha("other instructions"))
    read = failure_check(FindingWords.of(row), reader, (V.FailureClass.OUT_OF_BOUNDS,), "The text says so.",
                         response_sha256=sha("reply"), cost=Cost(model_calls=1))
    found = who_answered((*target.checks(row, freeze(target, row)), read))
    assert found == {"written_by": [AUTHOR.model], "checked_by": [ASKED], "refutations_rest_on": [],
                     "failures_read_by": [reader.model]}


def test_only_a_yes_behind_a_refutation_makes_the_planted_tests_count_as_not_run() -> None:
    target = Target()
    row = claim(target)
    checks = target.checks(row, freeze(target, row))
    other = replace(CHECKER, model="gemini-4-neon")
    mixed = (*checks[:-1], replace(checks[-1], checker=other))
    [stood_in] = [item for item in who_answered(mixed)["checked_by"] if item != ASKED]
    uses = tuple(CheckUse(item.subject, item.subject_id, item.answer, item.ref) for item in mixed)
    result = SimpleNamespace(outcome=V.Outcome.REFUTED, checks=uses, shared=())

    def judged(result: SimpleNamespace) -> dict[str, Any]:
        state = {**who_answered(mixed, [result]), "run_id": "run-1"}  # type: ignore[list-item]
        return agents([FindingSet("L", "ddnet", "fix_history", 0, (), {
            "pipeline": Answers("L", "pipeline", {}, runs=(state,))})], ASKED)

    found = judged(result)
    assert found["tested_another"] and found["stepped_in"] == [stood_in["model"]] == ["gemini-4-neon"]
    without = SimpleNamespace(**{**vars(result), "checks": uses[:-1]})
    refused = SimpleNamespace(**{**vars(result), "checks": (*uses[:-1], replace(uses[-1], answer=V.CheckAnswer.NO))})
    confirmed = SimpleNamespace(**{**vars(result), "outcome": V.Outcome.CONFIRMED})
    assert not any(judged(item)["tested_another"] for item in (without, refused, confirmed))
    assert judged(without)["stepped_in"] == ["gemini-4-neon"]


def test_run_without_a_saved_round_leaves_every_claim_it_read_undecided(tmp_path: Path) -> None:
    target = Target()
    row = claim(target)
    made = make_run(target, (row,), (), (no_contract(row),))
    run = tmp_path / made.saved.record.run_id
    intake = attempt(run, "job_lean_claim_intake", 1, "SUCCEEDED")
    took_in(intake, target, row)
    last = attempt(run, ROUND, 1, "FAILED", error="ValueError", job_lean_claim_intake=1)
    entry = [{"claims": str(intake / "out")}]

    found = read_runs("list-1", named(made), entry, tmp_path)
    assert {key: (part.outcome, part.reason, part.modelled) for key, part in found.rows.items()} == {
        "V-1": ("undecided", "no_saved_round", False)}
    [state] = found.runs
    assert (state["finished"], state["unfinished_jobs"]) == (False, [ROUND])
    assert [(part["job_id"], part["counts_for"]) for part in state["attempts"]] == [
        ("job_lean_claim_intake", "none"), (ROUND, "none")]
    scored = scored_on(found)
    assert any("did not finish" in note for note in scored["verdicts"]["value"]["notes"])
    assert f"not finished ({ROUND} did not finish)" in render({**scored, "corrections": []})

    with pytest.raises(ValueError, match="published version of list-1"):
        read_runs("list-1", {**named(made), "list_sha256": sha("another list")}, entry, tmp_path)
    with pytest.raises(ValueError, match="not a run that was named"):
        read_runs("list-1", {**named(made), "runs": []}, entry, tmp_path)
    with pytest.raises(ValueError, match="not the output of an attempt"):
        read_runs("list-1", named(made), [{"claims": str(last / "out")}], tmp_path)
    saved_in(attempt(run, ROUND, 2, "SUCCEEDED", job_lean_claim_intake=1), made)
    with pytest.raises(ValueError, match="has a saved round"):
        read_runs("list-1", named(made), entry, tmp_path)


def test_every_attempt_of_a_job_is_listed_with_what_it_cost(tmp_path: Path) -> None:
    target = Target()
    row = claim(target)
    made = make_run(target, (row,), (), (no_contract(row),))
    run = tmp_path / made.saved.record.run_id
    attempt(run, CHECK, 1, None)
    attempt(run, CHECK, 2, "FAILED", error="StepProcessCrash")
    attempt(run, CHECK, 3, "COMPLETED_WITH_GAPS", job_model_inference=1)
    entry = saved_in(attempt(run, ROUND, 1, "SUCCEEDED", **{CHECK: 3}), made)

    def call(kind: str, number: int, job_id: str = CHECK, **details: int | None) -> str:
        return json.dumps({"event_type": f"MODEL_CALL_{kind}", "job_id": job_id, "attempt_id": f"attempt_{number:04d}",
                           "details": details})

    log = run / "data/logs/pipeline.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text("\n".join((
        call("STARTED", 1), call("COMPLETED", 1, input_tokens=100, output_tokens=5), call("STARTED", 1),
        call("STARTED", 2), call("COMPLETED", 2, input_tokens=None, output_tokens=None),
        call("STARTED", 1, "job_model_inference"), call("STARTED", 3)[:-4])), encoding="utf-8")

    found = read_runs("list-1", named(made), [entry], tmp_path)
    [state] = found.runs
    assert [(part["job_id"], part["attempt_id"], part["status"], part["error"], part["wall_ms"], part["counts_for"])
            for part in state["attempts"]] == [
        (ROUND, "attempt_0001", "SUCCEEDED", None, 60_000, "all"),
        (CHECK, "attempt_0001", None, None, None, "none"),
        (CHECK, "attempt_0002", "FAILED", "StepProcessCrash", 120_000, "none"),
        (CHECK, "attempt_0003", "COMPLETED_WITH_GAPS", None, 180_000, "all")]
    assert [(part["model_calls"], part["calls_without_usage"], part["input_tokens"]) for part in state["attempts"]] == [
        (None, 0, None), (2, 1, 100), (1, 1, 0), (None, 0, None)]
    assert state["finished"] and state["ran_again"] == []
    report = render({**scored_on(found), "corrections": []})
    assert "stopped without a status | unknown | 2 (1 without usage) | 100 | 5 | nothing |" in report
    assert "Attempts used for nothing: 2. They took 2.0 minutes, without the 1 whose time is unknown." in report


def test_job_that_ran_again_after_it_had_ended_is_reported(tmp_path: Path) -> None:
    target = Target()
    row = claim(target)
    made = make_run(target, (row,), (), (no_contract(row),))
    run = tmp_path / made.saved.record.run_id
    attempt(run, CHECK, 1, "COMPLETED_WITH_GAPS")
    attempt(run, CHECK, 2, "SUCCEEDED")
    found = read_runs("list-1", named(made), [saved_in(attempt(run, ROUND, 1, "SUCCEEDED", **{CHECK: 2}), made)], tmp_path)
    assert found.runs[0]["ran_again"] == [CHECK]
    assert "had already ended ran again" in scored_on(found)["verdicts"]["value"]["notes"][-1]


def test_a_round_may_be_saved_later_if_no_job_before_it_ran_again(tmp_path: Path) -> None:
    target = Target()
    row = claim(target)
    made = make_run(target, (row,), (), (no_contract(row),))

    def saved_after(name: str, *first: str, checks: tuple[int, int], retry: bool = False) -> dict[str, Any]:
        """The run whose first attempt to save a round ended without one."""
        run = tmp_path / name / made.saved.record.run_id
        gaps = attempt(run, "job_lean_model_generation", 1, "COMPLETED_WITH_GAPS") / "gaps.jsonl"
        gaps.write_text(json.dumps({"retryable": retry}) + "\n", encoding="utf-8")
        for number, status in enumerate(first, 1):
            attempt(run, CHECK, number, status, job_lean_model_generation=1)
        attempt(run, ROUND, 1, "COMPLETED_WITH_GAPS", **{CHECK: checks[0]})
        entry = saved_in(attempt(run, ROUND, 2, "SUCCEEDED", **{CHECK: checks[1]}), made)
        [state] = read_runs("list-1", named(made), [entry], tmp_path).runs
        return state

    state = saved_after("only saved again", "SUCCEEDED", checks=(1, 1))
    assert state["ran_again"] == []
    assert [(part["attempt_id"], part["counts_for"]) for part in state["attempts"] if part["job_id"] == ROUND] == [
        ("attempt_0001", "none"), ("attempt_0002", "all")]
    assert saved_after("had not ended", "FAILED", "SUCCEEDED", checks=(1, 2))["ran_again"] == []
    assert saved_after("a tool had failed", "SUCCEEDED", "SUCCEEDED", checks=(1, 2), retry=True)["ran_again"] == [CHECK]
    with pytest.raises(ValueError, match="must not run again"):
        saved_after("decided again", "SUCCEEDED", "SUCCEEDED", checks=(1, 2))

    run = tmp_path / "decided again" / made.saved.record.run_id
    intake = attempt(run, "job_lean_claim_intake", 1, "SUCCEEDED")
    took_in(intake, target, row)
    found = read_runs("list-1", named(made), [{"claims": str(intake / "out")}], tmp_path)
    assert (found.rows["V-1"].reason, found.runs[0]["finished"]) == ("no_saved_round", True)
    assert "a round saved later does not count" in render({**scored_on(found), "corrections": []})


def test_second_attempt_counts_only_for_what_missed_the_first(tmp_path: Path) -> None:
    target = Target()
    kept, loose = claim(target), claim(target, claim_id="V-3")
    lost = claim(target, claim_id="V-2", statement="parse reads the byte after the last field.")
    proposition = freeze(target, kept)
    other = freeze(target, lost)
    build = JobState("job_lean_model_generation", ProducerStatus.SUCCEEDED, (), (), Cost(wall_ms=500))

    def run_of(checked: int, *results: Any) -> Run:
        used = tuple(row for row in (proposition, other) if any(found.proposition == row.ref for found in results))
        return make_run(target, (kept, lost, loose), (Decided(target, results, used),), (no_contract(loose),),
                        jobs=(build, JobState(CHECK, ProducerStatus.SUCCEEDED, (), (), Cost(wall_ms=checked))))

    failure = V.UndecidedReason.TOOL_FAILURE
    first = run_of(40, refuted(target, kept, proposition), without_answer(lost, failure, "The model did not answer."))
    second = run_of(60, confirmed(target, kept, proposition), refuted(target, lost, other))
    run = tmp_path / first.saved.record.run_id
    for number in (1, 2):
        attempt(run, CHECK, number, "SUCCEEDED")
    entries = [saved_in(attempt(run, ROUND, number, "SUCCEEDED", **{CHECK: number}), made)
               for number, made in ((1, first), (2, second))]

    once = read_runs("list-1", named(first), entries[:1], tmp_path)
    assert (once.rows["V-2"].outcome, once.runs[0]["finished"]) == ("undecided", True)
    both = read_runs("list-1", named(first), entries, tmp_path)
    assert {key: row.outcome for key, row in both.rows.items()} == {
        "V-1": "refuted", "V-2": "refuted", "V-3": "undecided"}
    assert both.second["V-1"].outcome == "confirmed" and both.stopped == {"V-2"}
    assert [part["counts_for"] for part in both.runs[0]["attempts"]] == ["all", "missed_attempt"] * 2
    assert both.build is not None and once.build is not None and both.total is not None and once.total is not None
    assert both.build == once.build  # The model was made once.
    fresh = sum(item.cost.wall_ms for item in second.bundle(target.component).record.items
                if item not in first.bundle(target.component).record.items)
    assert both.total.wall_ms - once.total.wall_ms == 60 + fresh

    scored = scored_on(both)
    assert [(row["finding_id"], row["first"], row["second"], row["counts"]) for row in scored["lists"][0]["second_attempt"]] == [
        ("V-1", "refuted", "confirmed", "first"), ("V-2", "missed its attempt", "refuted", "second")]
    assert "counts for the 1 claim that had missed the first one" in scored["verdicts"]["value"]["notes"][-1]
    assert "| V-1 | not real | refuted | confirmed | first |" in render({**scored, "corrections": []})

    with pytest.raises(ValueError, match="cannot count"):
        read_runs("list-1", named(first), entries[1:], tmp_path)
    with pytest.raises(ValueError, match="no third"):
        read_runs("list-1", named(first), [*entries, entries[1]], tmp_path)


@pytest.mark.parametrize(("second", "problem", "enough", "says"), [
    (V.UndecidedReason.INCOMPLETE_CLAIM, None, False, None),
    (V.UndecidedReason.TOOL_FAILURE, None, True, "Claims that a failed tool stopped: 2."),
    (V.UndecidedReason.NOT_REACHED, None, True, "Claims that were never tried, or that need a fact that was never tried: 1."),
    (V.UndecidedReason.RESOURCE_LIMIT, None, False, None),
    (V.UndecidedReason.INTERNAL_FACT_NOT_PROVED, NOT_ATTEMPTED, True, "a fact that was never tried: 1."),
    (V.UndecidedReason.INTERNAL_FACT_NOT_PROVED, "Lean refused the proof", False, None),
], ids=["one", "two-failures", "never-reached", "limit-used-up", "fact-never-tried", "fact-tried"])
def test_second_attempt_needs_a_tenth_of_the_covered_claims_without_an_attempt(
        tmp_path: Path, second: V.UndecidedReason, problem: str | None, enough: bool, says: str | None) -> None:
    """Of 21 claims, one has no contract. A tool failed on one of the 20 others, and two are a tenth."""
    target = Target()
    rows = tuple(claim(target, claim_id=f"V-{number}") for number in range(21))
    reasons = (V.UndecidedReason.NO_COMPONENT_CONTRACT, V.UndecidedReason.TOOL_FAILURE, second,
               *[V.UndecidedReason.INCOMPLETE_CLAIM] * 18)
    results = [without_answer(row, reason, "See the reason.") for row, reason in zip(rows, reasons, strict=True)]
    if problem:
        results[2] = replace(results[2], facts=(FactUse("F-1", None, None, problem),))
    made = make_run(target, rows, (), tuple(results))
    run = tmp_path / made.saved.record.run_id
    entries = [saved_in(attempt(run, ROUND, number, "SUCCEEDED"), made) for number in (1, 2)]
    if enough:
        found = read_runs("list-1", named(made), entries, tmp_path)
        assert found.stopped == {"V-1", "V-2"}
        assert says and says in render({**scored_on(found), "corrections": []})
    else:
        with pytest.raises(ValueError, match="1 of 20 covered claims of list-1 missed their attempt"):
            read_runs("list-1", named(made), entries, tmp_path)


# -- files -----------------------------------------------------------------------------------------------


def write(path: Path, content: object) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(content), encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def files(tmp_path: Path) -> Path:
    """A root with one published list, and a private folder with its labels and answers."""
    root, private = tmp_path / "root", tmp_path / "private"
    keys = ("F-1", "F-2")
    listed = write(root / "data/lists/r0.json", {"findings": [
        {"finding_id": key, "snapshot_id": "v1", "cwe": cwe, "locations": [{"path": f"{folder}/a.cpp"} for folder in folders]}
        for key, cwe, folders in zip(keys, ("CWE-787", "CWE-125"), (("src",), ("src", "app")), strict=True)]})
    labels = write(private / "labels.json", {"schema": LABELS_SCHEMA, "list_id": "L-r0", "labels": [
        {"finding_id": key, "label": name, "certainty": sure, "stratum": "in_scope", "key": key}
        for key, name, sure in zip(keys, ("real", "not_real"), ("certain", "judgment"), strict=True)]})
    second = write(private / "second.json", {"schema": SECOND_LABELS_SCHEMA, "labels": [
        {"finding_id": "F-2", "evidence_kind": "source_reading", "second_label": "real"}]})
    write(root / "data/lean/evaluation/registry.json", {"rounds": [{
        "list_id": "L-r0", "target": "demo", "source": "fix_history", "round": 0, "list_path": "data/lists/r0.json",
        "list_sha256": listed, "labels_sha256": labels, "second_labels_sha256": second}]})
    write(private / "pipeline.json", {"schema": ANSWERS_SCHEMA, "list_id": "L-r0", "method": "pipeline", "answers": [
        {"finding_id": key, "outcome": "refuted", "statement": "yes", "assumptions": "yes"} for key in keys]})
    write(private / "planted.json", {"schema": PLANTED_SCHEMA, "checker": ASKED, "statements": [
        *({"kind": "wrong", "answer": "yes" if index < 2 else "no"} for index in range(20)),
        {"kind": "matching", "answer": "yes"}]})
    write(private / "manifest.json", {
        "schema": MANIFEST_SCHEMA, "planted": "planted.json",
        "sets": [{"list_id": "L-r0", "labels": "labels.json", "second_labels": "second.json",
                  "answers": ["pipeline.json"]}],
        "causes": [{"list_id": "L-r0", "finding_id": "F-1", "cause": "false_assumption_accepted"}],
        "corrections": [{"list_id": "L-r0", "finding_id": "F-1", "label": "not_real", "certainty": "certain"}]})
    return tmp_path


def run(files: Path, output: Path) -> int:
    return main([str(files / "private/manifest.json"), "--root", str(files / "root"), "--output", str(output)])


@pytest.mark.parametrize(("source", "kind"), [("fix_history", "source_reading"), ("harder_cases", None)])
def test_harder_cases_do_not_take_the_second_agents_evidence_as_their_own(
        files: Path, source: str, kind: str | None) -> None:
    path = files / "root/data/lean/evaluation/registry.json"
    registry = json.loads(path.read_text(encoding="utf-8"))
    registry["rounds"][0]["source"] = source
    write(path, registry)
    manifest = json.loads((files / "private/manifest.json").read_text(encoding="utf-8"))
    sets, disagreements = load_sets(manifest, files / "private", files / "root", ())
    assert sets[0].cases[1].label.evidence_kind == kind
    assert [(row.label.memory, sorted(row.label.programs)) for row in sets[0].cases] == [
        (True, ["demo/v1/src"]), (False, ["demo/v1/app", "demo/v1/src"])]
    assert disagreements == {"L-r0": 1}


def test_findings_that_were_not_tested_must_be_the_registered_ones(files: Path) -> None:
    path, manifest = files / "root/data/lean/evaluation/registry.json", files / "private/manifest.json"
    write(files / "private/esbmc.json", {"schema": ANSWERS_SCHEMA, "list_id": "L-r0", "method": "esbmc", "answers": [
        {"finding_id": "F-1", "outcome": "not_tested", "reason": "blocked"}, {"finding_id": "F-2", "outcome": "undecided"}]})
    listed = json.loads(manifest.read_text(encoding="utf-8"))
    listed["sets"][0]["answers"].append("esbmc.json")
    with pytest.raises(ValueError, match="not tested are not the registered ones"):
        load_sets(listed, files / "private", files / "root", ())
    registry = json.loads(path.read_text(encoding="utf-8"))
    registry["rounds"][0]["not_tested_sha256"] = hashlib.sha256(b"esbmc F-1 blocked\n").hexdigest()
    write(path, registry)
    sets, _ = load_sets(listed, files / "private", files / "root", ())
    assert sets[0].cases[0].answers["esbmc"].outcome == "not_tested"


def test_a_named_run_needs_an_entry_list_that_still_counts(files: Path) -> None:
    path, manifest = files / "root/data/lean/evaluation/registry.json", files / "private/manifest.json"
    registry, listed = (json.loads(item.read_text(encoding="utf-8")) for item in (path, manifest))
    registry["rounds"][0]["runs"] = [{"run_id": "run-0", "snapshot_id": "v1", "entries_sha256": sha("entries")}]
    registry["entry_lists"] = [{"list_id": "L-r0", "snapshot_id": "v1", "sha256": sha("entries")}]
    write(path, registry)
    assert load_sets(listed, files / "private", files / "root", ())
    registry["entry_lists"][0]["replaced"] = "It was extended."
    write(path, registry)
    with pytest.raises(ValueError, match="run-0 was not compared with the registered entry list"):
        load_sets(listed, files / "private", files / "root", ())


def test_the_image_for_other_projects_is_the_one_registered_for_the_target_of_the_list(
        files: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path, manifest = files / "root/data/lean/evaluation/registry.json", files / "private/manifest.json"
    registry, listed = (json.loads(item.read_text(encoding="utf-8")) for item in (path, manifest))
    listed["sets"][0].update(answers=[], runs=[{"path": "out", "sha256": sha("run")}])
    registry["other_projects_image"] = {registry["rounds"][0]["target"]: {"name": "a"}, "another": {"name": "b"}}
    write(path, registry)
    seen: list[Any] = []

    def read(list_id: str, known: dict[str, Any], *rest: Any) -> Answers:
        seen.append(known["other_projects_image"])
        return Answers(list_id, "pipeline", {})

    monkeypatch.setattr("appsec_review.reporting.formalization_score.read_runs", read)
    load_sets(listed, files / "private", files / "root", ())
    assert seen == [{"name": "a"}]


@pytest.fixture
def outside(files: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The test folder is inside this repository, so pretend that no parent folder is one."""
    real = Path.exists
    monkeypatch.setattr(Path, "exists", lambda self, **rest: self.parent == files / "repo" and real(self, **rest)
                        if self.name == ".git" else real(self, **rest))
    return files / "out"


def test_command_scores_the_original_and_the_corrected_labels(files: Path, outside: Path) -> None:
    assert run(files, outside) == 0
    found = json.loads((outside / "score.json").read_text(encoding="utf-8"))
    assert found["second_label_disagreements"] == {"L-r0": 1}
    assert found["safety"]["certain"]["real_wrongly_refuted"] == 1
    assert found["with_corrected_labels"]["safety"]["certain"]["real_wrongly_refuted"] == 0
    assert found["wrong_refutations"][0]["cause"] == "false_assumption_accepted"
    assert found["planted_statements"]["wrong_accepted_rate"]["rate"] == 0.1
    report = (outside / "score.md").read_text(encoding="utf-8")
    assert "Real issues wrongly refuted: 1 of 1" in report and "1 labels were corrected" in report
    assert "Cost not measured: Lean pipeline." in report and "$0.00" not in report


@pytest.mark.parametrize(("asked", "row"), [
    (20, {"set_sha256": "a" * 64, "native_runs": 19}), (19, {"set_sha256": "a" * 64, "native_runs": 19}),
    (20, {"conditions_sha256": "a" * 64})], ids=["whole-set", "item-missing", "set-not-registered"])
def test_a_planted_set_with_a_mark_counts_only_whole_and_registered(
        files: Path, outside: Path, asked: int, row: dict[str, Any]) -> None:
    for path, change in (
            (files / "root/data/lean/evaluation/registry.json", lambda raw: raw.update(planted=[
                {"kind": "ruled_out_inputs", "wrong": 20, "correct": 20, "replaced": 3, **row}])),
            (files / "private/planted.json", lambda raw: raw.update(ruled_out_inputs=ruled_out(asked, 1, 0)))):
        raw = json.loads(path.read_text(encoding="utf-8"))
        change(raw)
        write(path, raw)
    if asked < 20 or "set_sha256" not in row:
        with pytest.raises(ValueError, match="planted ruled_out_inputs are not the whole registered set"):
            score_manifest(files / "private/manifest.json", files / "root")
        return
    assert run(files, outside) == 0
    report = (outside / "score.md").read_text(encoding="utf-8")
    assert "replaced before the first call because of a doubt: 3. False ones with a native run that shows it: 19 of 20." in report


def test_a_list_that_is_not_published_yet_is_read_from_the_private_folder(files: Path, outside: Path) -> None:
    (files / "root/data/lists/r0.json").rename(files / "private/r0.json")
    for path, change in ((files / "root/data/lean/evaluation/registry.json",
                          lambda raw: raw["rounds"][0].update(list_path=None)),
                         (files / "private/manifest.json", lambda raw: raw["sets"][0].update(list="r0.json"))):
        raw = json.loads(path.read_text(encoding="utf-8"))
        change(raw)
        write(path, raw)
    registry = json.loads((files / "root/data/lean/evaluation/registry.json").read_text(encoding="utf-8"))
    seen = {"date": "2026-01-01", "who": "One session", "saw": "read the list."}
    registry["rounds"][0]["runs"] = [{"run_id": "run-0", "no_result": "It was started without its contracts."}]
    registry["exposures"] = [{"list_id": registry["rounds"][0]["list_id"], **seen}, {"list_id": "another", **seen},
                             {**seen, "list_id": "all", "who": "Another session"}]
    write(files / "root/data/lean/evaluation/registry.json", registry)
    assert run(files, outside) == 0
    text = (outside / "score.md").read_text(encoding="utf-8")
    assert text.count("One session read the list.") == 1 and "L-r0, run-0: It was started without" in text
    assert "- all lists, 2026-01-01: Another session read the list." in text
    write(files / "private/r0.json", {"findings": []})
    with pytest.raises(ValueError, match="not the registered one"):
        run(files, outside)


def test_command_refuses_changed_labels_and_output_inside_a_repository(files: Path, outside: Path) -> None:
    (files / "repo/.git").mkdir(parents=True)
    with pytest.raises(SystemExit):
        run(files, files / "repo/out")
    path = files / "private/labels.json"
    path.write_text(path.read_text(encoding="utf-8").replace("not_real", "real"), encoding="utf-8")
    with pytest.raises(ValueError, match="not the registered one"):
        run(files, outside)


PLANTED_NO = {"schema": PLANTED_SCHEMA, "checker": ASKED, "statements": [{"kind": "wrong", "answer": "no"}] * 20}


def read_well(count: int, **changes: Any) -> list[Case]:
    """20 real findings and 20 that aren't, all judged rightly by the pipeline. ESBMC left the first ones open."""
    return [replace(row, answers={**row.answers, "esbmc": undecided(row.label.finding_id, favourable=True, **changes)})
            if index < count else row for index, row in enumerate(group(20, 20, 20))]


@pytest.mark.parametrize(("count", "changes", "withheld"), [
    (0, {}, False), (1, {}, False), (20, {}, True), (20, {"statement": "no"}, False)],
    ids=["one-reading", "same-verdict", "other-verdict", "statement-rejected"])
def test_a_verdict_that_the_best_reading_for_the_tools_changes_is_withheld(
        count: int, changes: dict[str, str], withheld: bool) -> None:
    changes = {name: CheckAnswer(value) for name, value in changes.items()}
    found = score([FindingSet("L", "ddnet", "fix_history", 0, tuple(read_well(count, **changes)), {})], planted=PLANTED_NO)
    row, text = found["verdicts"]["value"], render({**found, "corrections": []})
    assert (row["verdict"], row["withheld"]) == (("Not enough evidence", True) if withheld else ("Has value", False))
    assert row["with_judgment_calls"]["verdict"] == row["verdict"]
    assert row["without_described_functions"]["verdict"] == row["verdict"]
    assert found["lists"][0]["right_only_in_best_reading"]["esbmc"] == (0 if changes else count)
    assert ("**Has value** (rule 2)" in text) is not withheld
    assert ("can be read in two ways" in text) is withheld
    assert ("is the same" in text) is (count > 0 and not withheld)


def test_the_best_reading_never_refutes_a_real_finding() -> None:
    item = FindingSet("L", "T", "fix_history", 0, (case(real=True, esbmc=undecided(favourable=True)),), {})
    assert best_for_tools(item) == item


@pytest.mark.parametrize(("method", "row"), [
    ("sanitizers", {"outcome": "undecided"}), ("pipeline", {"outcome": "undecided"}), ("cbmc", {"outcome": "refuted"})])
def test_only_a_bounded_tool_that_left_a_finding_open_has_a_best_reading(method: str, row: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="favourable"):
        Answer.from_mapping({"finding_id": "F", "favourable": True, **row}, method)


def corrected(method: str = "esbmc", **changes: Any) -> Answers:
    return Answers.from_mapping({
        "schema": ANSWERS_SCHEMA, "list_id": "L", "method": method, "note": "Its code was changed during the run.",
        "answers": [{"finding_id": "F", "outcome": "undecided"}], "repeated": [{
            "finding_id": "F", "corrected": "an assumption", "second": {"outcome": "holds", "seconds": 90},
            "first": {"outcome": "undecided", "reasons": ["loop_cut"]}, **changes}]})


def test_report_lists_corrected_harnesses_and_what_to_know_about_the_answers() -> None:
    item = FindingSet("L", "ddnet", "fix_history", 0, (case(real=False, esbmc=undecided()),), {"esbmc": corrected()})
    found = score([item])
    text = render({**found, "corrections": []})
    assert "| ESBMC | F | not real | an assumption | undecided (loop cut) | holds, 1.5 minutes |" in text
    assert "ESBMC: Its code was changed during the run." in text
    assert any("Its code was changed" in note for note in found["verdicts"]["value"]["notes"])


@pytest.mark.parametrize(("method", "changes"), [
    ("model_reading", {}), ("esbmc", {"finding_id": "G"}), ("esbmc", {"corrected": ""}),
    ("esbmc", {"first": {"outcome": "refuted"}})], ids=["no-tool", "no-answer", "no-reason", "no-outcome"])
def test_a_corrected_harness_needs_its_reason_and_both_results(method: str, changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        corrected(method, **changes)


def outside_answers(wrong_accepted: int, correct: int, model: str = CHECKER.model or "") -> dict[str, Any]:
    """The whole test of answers of outside functions, as one agent answered it."""
    return {"checker": {**ASKED, "model": model}, "items": [
        *({"kind": "wrong", "error": OUTSIDE_ANSWER_ERRORS[index % 5], "answer": "yes" if index < wrong_accepted else "no"}
          for index in range(20)),
        *({"kind": "matching", "answer": "yes" if index < correct else "cannot_tell"} for index in range(20)),
        *({"kind": "unshown", "answer": "yes" if index < 1 else "cannot_tell"} for index in range(4))]}


@pytest.mark.parametrize(("tests", "counts_as", "at_most"), [
    ([outside_answers(1, 19)], "confirmed", "confirmed"),
    ([outside_answers(3, 19)], "undecided", "undecided"),
    ([outside_answers(0, 14)], "undecided", "undecided"),
    ([], "undecided", "confirmed"),
    ([outside_answers(0, 20, "gemini-4-neon")], "undecided", "confirmed"),
], ids=["passed", "accepts-too-much", "rejects-too-much", "never-tested", "only-another-agent-tested"])
def test_a_confirmation_needs_an_agent_that_passed_the_test_of_outside_answers(
        tests: list[Any], counts_as: str, at_most: str) -> None:
    needs = says_confirmed(outside_answers_by=(agent_name(ASKED),))
    given = [FindingSet("L", "T", "fix_history", 0, (
        case(pipeline=needs, before=needs), case(pipeline=says_confirmed(), about=label("other"))), {})]
    planted = {"schema": PLANTED_SCHEMA, "checker": ASKED, "statements": [], "outside_answers": tests}
    [counted], lost = with_outside_answers(given, outside_answer_tests(planted))
    first, other = counted.cases
    for row in (first.answers["pipeline"], first.before):
        assert (settle(row, unasked=False), settle(row, unasked=True)) == (counts_as, at_most)
    assert settle(other.answers["pipeline"], unasked=False) == "confirmed"
    assert lost == ([] if counts_as == "confirmed" else [{"list_id": "L", "finding_id": "F"}])
    text = render({**score(given, planted=planted), "corrections": []})
    assert ("judged the answer of an outside function: 1" in text) is bool(lost)
    assert ("outside functions: the test has not run" in text) is (not tests)


def test_every_agent_takes_the_test_of_outside_answers_by_itself() -> None:
    planted = {"schema": PLANTED_SCHEMA, "checker": ASKED, "statements": [],
               "outside_answers": [outside_answers(1, 19), outside_answers(6, 20, "gemini-4-neon")]}
    first, second = outside_answer_tests(planted).values()
    assert (first["passed"], second["passed"]) == (True, False)
    assert (first["wrong"], first["matching"], first["unshown"], first["unshown_accepted"]) == (20, 20, 4, 1)
    assert [row["accepted"] for row in second["by_error"].values()] == [2, 1, 1, 1, 1]
    text = render({**score([], planted=planted), "corrections": []})
    assert ("asked of gemini-4-neon: The checking agent accepted 6 of 20 answers that the function can't give and 20 of "
            "20 correct ones. That fails the test fixed beforehand.") in text
    assert "Of 4 more about functions of the target whose source was missing, it accepted 1." in text
    assert "| gemini-4-neon | impossible result | 4 | 2 |" in text
    with pytest.raises(ValueError, match="twice"):
        outside_answer_tests({"outside_answers": [outside_answers(0, 20), outside_answers(1, 20)]})


def test_the_test_of_outside_answers_counts_only_whole_and_registered() -> None:
    whole = outside_answers(0, 20)
    row = {"kind": "outside_answers", "set_sha256": "a" * 64, "wrong": 20, "correct": 20, "unshown": 4, "replaced": 0,
           "native_runs": None}
    found = planted_sets({"outside_answers": [whole]}, [row])
    assert found == {"outside_answers": {"wrong": 20, "replaced": 0, "native_runs": None}}
    part = {**whole, "items": whole["items"][:-1]}
    for given, registered in (([whole, part], [row]), ([whole], [{"kind": "outside_answers", "calls_sha256": "a" * 64}])):
        with pytest.raises(ValueError, match="not the whole registered set"):
            planted_sets({"outside_answers": given}, registered)


def test_a_yes_that_the_pipeline_would_not_count_accepts_nothing() -> None:
    wrong, right = {"kind": "wrong", "answer": "yes"}, {"kind": "matching", "answer": "yes"}
    ruled = ruled_out(20, 2, 0)
    found = planted_summary({
        "schema": PLANTED_SCHEMA, "checker": ASKED,
        "statements": [wrong, {**wrong, "not_counted": "source_missing"}, {**right, "not_counted": "direct_caller"}, right],
        "ruled_out_inputs": [{**ruled[0], "not_counted": "source_missing"}, *ruled[1:]]})
    assert (found["wrong_accepted"], found["matching_rejected"]) == (1, 1)
    assert found["yes_not_counted"] == {
        "source_missing": {"wrong": 1, "matching": 0}, "direct_caller": {"wrong": 0, "matching": 1}}
    assert found["ruled_out_inputs"]["wrong_accepted"] == 1
    text = render({**score([], planted={"schema": PLANTED_SCHEMA, "checker": ASKED, "statements": [
        {**wrong, "not_counted": "source_missing"}]}), "corrections": []})
    assert "| statements | source was missing from the question | 1 | 0 |" in text
    for row in ({"answer": "no", "not_counted": "source_missing"}, {"answer": "yes", "not_counted": "other"}):
        with pytest.raises(ValueError, match="not_counted"):
            planted_summary({"schema": PLANTED_SCHEMA, "checker": ASKED, "statements": [{"kind": "wrong", **row}]})
