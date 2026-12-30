"""A role that is asked again with more source: each question keeps or changes its answer by itself."""
from __future__ import annotations

from dataclasses import replace
import json

import pytest

from appsec_review.config.owasp import ReviewFlow
from appsec_review.inference import ModelOutputError, ModelResult
from appsec_review.owasp_workbench import assessment, batching, follow_up, relied_on
from appsec_review.owasp_workbench.batching import Part
from appsec_review.owasp_workbench.known_callers import KNOWN_CALLERS, of_calls
from appsec_review.owasp_workbench.missing_source import C_CPP
from appsec_review.owasp_workbench.stages import STAGE_SCHEMA
from tests.unit.job_owasp_control_assessment.test_audit_assessment import unknown_turn
from tests.unit.job_owasp_control_assessment.test_missing_source import LISTED
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import (
    REVIEWER, SOURCE, answer, four_questions, run,
)

FAILS, PASSES, OPEN, OTHER = "not_satisfied", "satisfied", "cannot_verify", "not_applicable"
UNCITED = "uncited"
MISSING = ("The body of clean_name is not in the evidence", "The body of `unrelated` is not in the evidence", "Unknown")
ASSESSOR, CHECKER, THIRD = "control_assessor", "independent_reviewer", "third"


@pytest.fixture
def case(accepted, settings):
    """Four questions about app.py; the first is the one that gets an answer, the others name source of names.py."""
    given = accepted({"app.py": SOURCE, "names.py": LISTED})
    first, other = given.files
    boundary, package, settings = four_questions(given, [first], settings)
    package["expansion_identities"] = [other.identity]
    return boundary, package, replace(settings, cannot_verify_review_share=0.0, max_turns=4, max_assessor_rounds=3)


def questions(case):
    return [item["obligation_id"] for item in case[1]["proof_obligations"] if item["supported"]]


def asked_as(request):
    return THIRD if request.model == THIRD else request.role


def scope(request):
    return [item["obligation_id"] for item in request.task_input["packages"][0]["proof_obligations"]]


def says(case, plan, calls=None, served=None):
    """Per role what it answers to the first question in each round; the last answer repeats.

    A single answer in a tuple is given to every question, so that the next role gets them all.
    """
    first, counts = questions(case)[0], {}

    def infer(request, **_):
        if first not in scope(request):  # Another part of the review, which is of no interest here.
            return ModelResult(unknown_turn(request), served_model=request.model)
        role = asked_as(request)
        turn = counts[role] = counts.get(role, 0) + 1
        if calls is not None:
            calls.append(request)
        outcomes = plan[role]
        if isinstance(outcomes, Exception):
            raise outcomes
        proposal = answer(request).proposal
        for item in proposal["results"][0]["obligations"]:
            wanted = outcomes[min(turn, len(outcomes)) - 1] if item["obligation_id"] == first else (
                outcomes[0] if isinstance(outcomes, tuple) else OPEN)
            cited, item["contradictory"] = item["contradictory"], []
            item["outcome"] = FAILS if wanted == UNCITED else wanted
            item["rationale"] = f"{role} answer {turn}"
            if wanted == FAILS:
                item["contradictory"] = cited
            elif wanted in {PASSES, OTHER}:
                item["supporting"] = cited
            elif item["obligation_id"] != first and turn < len(outcomes):
                item["rationale"] = MISSING[turn - 1]
        return ModelResult(proposal, served_model=(served or {}).get((role, turn), request.model))
    return infer


def first_answer(case, role_result):
    row, = role_result["proposal"]["results"]
    return next(item for item in row["obligations"] if item["obligation_id"] == questions(case)[0])


def final(case, result):
    row, = result["results"]
    return next(item for item in row["obligations"] if item["obligation"]["obligation_id"] == questions(case)[0])


@pytest.mark.parametrize("role", [ASSESSOR, CHECKER])
@pytest.mark.parametrize("rounds, taken, notes", [
    ([FAILS, OPEN], (FAILS, 1), [(OPEN, "after", 2)]),
    ([FAILS, PASSES], (FAILS, 1), [(PASSES, "after", 2)]),
    ([FAILS, OTHER], (FAILS, 1), [(OTHER, "after", 2)]),
    ([FAILS, FAILS], (FAILS, 2), []),
    ([FAILS, UNCITED], (FAILS, 1), []),
    ([FAILS, FAILS, PASSES], (FAILS, 2), [(PASSES, "after", 3)]),
    ([FAILS, OPEN, PASSES], (FAILS, 1), [(PASSES, "after", 3), (OPEN, "after", 2)]),
    ([UNCITED, PASSES], (PASSES, 2), [(FAILS, "before", 1)]),
    ([UNCITED, OPEN, OPEN], (OPEN, 3), [(FAILS, "before", 1)]),
    ([PASSES, OPEN], (OPEN, 2), []),
    ([OTHER, OPEN], (OPEN, 2), []),
    ([PASSES, FAILS], (FAILS, 2), []),
    ([OPEN, FAILS], (FAILS, 2), []),
    ([OPEN, PASSES], (PASSES, 2), []),
    ([OPEN, PASSES, OPEN], (OPEN, 3), []),
    ([OTHER, PASSES], (OTHER, 1), [(PASSES, "after", 2)]),
], ids=lambda value: "-".join(value) if value and isinstance(value[0], str) and isinstance(value, list) else "")
def test_only_an_open_question_takes_the_new_answer_and_a_cited_failure_stays(case, tmp_path, role, rounds, taken, notes):
    plan = {ASSESSOR: (FAILS,), CHECKER: [FAILS], role: rounds}
    calls = []
    result = run(case, tmp_path, says(case, plan, calls))
    assert sum(call.role == role and questions(case)[0] in scope(call) for call in calls) == len(rounds)
    item = first_answer(case, result["worker" if role == ASSESSOR else "independent_review"])
    assert (item["outcome"], item["rationale"]) == (taken[0], f"{role} answer {taken[1]}")
    assert item["limitations"] == [
        f"The same model said {outcome} {when} it had read more source: {role} answer {turn}"
        for outcome, when, turn in notes]


@pytest.mark.parametrize("later", [OPEN, PASSES])
def test_a_failure_that_its_own_model_read_otherwise_goes_on_to_the_reviewer(case, tmp_path, later):
    agreed = final(case, run(case, tmp_path / "agreed", says(case, {ASSESSOR: [FAILS, later], CHECKER: [FAILS]})))
    assert agreed["disposition"] == "independently_assessed" and agreed["final_outcome"] == FAILS
    assert any(text.startswith(f"The same model said {later} after") for text in agreed["limitations"])
    result = run(case, tmp_path / "denied", says(case, {ASSESSOR: [FAILS, later], CHECKER: [PASSES]}))
    assert final(case, result)["disposition"] == result["results"][0]["verification_status"] == "dissent"
    assert [lead["verification_outcome"] for lead in result["results"][0]["observations"]] == ["dissent"]


def test_an_uncited_failure_that_became_open_is_still_reviewed(case, tmp_path):
    calls = []
    run(case, tmp_path, says(case, {ASSESSOR: [UNCITED, OPEN], CHECKER: [OPEN]}, calls))
    review, = (call for call in calls if call.role == CHECKER)
    assert set(scope(review)) & set(questions(case)) == set(questions(case)[:1])


def _readings(call):
    return {item["obligation_id"]: item["readings"] for item in call.task_input["packages"][0]["proof_obligations"]
            if "readings" in item}


def test_both_readings_go_to_the_next_checks_without_saying_which_one_is_the_answer(case, tmp_path):
    third = {**REVIEWER, "model": THIRD}
    seen = {}
    for name, rounds in (("kept", [FAILS, PASSES]), ("dropped", [UNCITED, PASSES])):
        calls = []
        run(case, tmp_path / name, says(case, {ASSESSOR: rounds, CHECKER: [FAILS], THIRD: [FAILS]}, calls),
            failure_profile=third)
        assert not any(_readings(call) for call in calls if call.role == ASSESSOR)
        seen[name] = [_readings(call) for call in calls if call.role != ASSESSOR]
    assert len(seen["kept"]) == 2 and len(seen["dropped"]) == 1  # The third model is asked only about agreed failures.
    expected = {questions(case)[0]: {"rule": follow_up.READINGS_RULE, "read_as": [
        {"outcome": FAILS, "reason": f"{ASSESSOR} answer 1"}, {"outcome": PASSES, "reason": f"{ASSESSOR} answer 2"}]}}
    assert all(readings == expected for readings in (*seen["kept"], *seen["dropped"]))


def test_without_two_readings_nobody_gets_an_earlier_answer(case, tmp_path):
    calls = []
    run(case, tmp_path, says(case, {ASSESSOR: [OPEN, FAILS], CHECKER: [FAILS]}, calls))
    assert not any(_readings(call) for call in calls)
    review = next(call for call in calls if call.role == CHECKER)
    assert "readings" not in json.dumps(review.task_input["packages"]) and f"{ASSESSOR} answer" not in str(review)


def test_a_kept_answer_belongs_to_the_model_that_gave_it(case, tmp_path):
    served = {(ASSESSOR, 1): "one", (ASSESSOR, 2): "two", (CHECKER, 1): "two"}
    plan = {ASSESSOR: [FAILS, OPEN], CHECKER: [FAILS]}
    result = run(case, tmp_path, says(case, plan, served=served))
    row_id = case[1]["row_id"]
    first, *others = questions(case)
    by = result["worker"]["answered_by"][row_id]
    assert by[first]["served"] == ["one"]
    assert all(by[other]["served"] == ["two"] for other in others)
    assert final(case, result)["disposition"] == "independently_assessed"
    again = run(case, tmp_path, says(case, {}))
    assert again["worker"]["answered_by"] == result["worker"]["answered_by"]
    assert again["metrics"]["reused_model_results"] == 2 and final(case, again) == final(case, result)


def test_a_restart_after_the_assessor_keeps_the_merged_answer_and_both_readings(case, tmp_path):
    plan = {ASSESSOR: [FAILS, PASSES], CHECKER: RuntimeError("stopped")}
    try:
        run(case, tmp_path, says(case, plan))
    except RuntimeError:
        pass
    calls = []
    result = run(case, tmp_path, says(case, {CHECKER: [FAILS]}, calls))
    assert [call.role for call in calls] == [CHECKER] and list(_readings(calls[0])) == questions(case)[:1]
    assert final(case, result)["final_outcome"] == FAILS


def test_an_answer_that_was_merged_by_another_rule_is_not_reused(case, tmp_path, monkeypatch):
    plan = {ASSESSOR: [FAILS, OPEN], CHECKER: [FAILS]}
    run(case, tmp_path, says(case, plan))
    monkeypatch.setattr(follow_up, "RULE", "another")
    calls = []
    run(case, tmp_path, says(case, plan, calls))
    assert [call.role for call in calls] == [ASSESSOR, ASSESSOR, CHECKER]


def test_a_refused_question_keeps_the_answer_it_had():
    def said(outcome):
        return {"results": [{"row_id": "r", "obligations": [
            {"obligation_id": "o", "outcome": outcome, "rationale": outcome, "limitations": []}]}]}

    limits = {"stands": lambda *_: False, "refused": lambda item: item["rationale"] == OPEN,
              "max_items": 4, "max_chars": 200}
    for outcome in (FAILS, PASSES, OTHER):
        assert follow_up.merged(said(outcome), said(OPEN), **limits) == (said(outcome), {("r", "o")})


def test_a_note_stays_when_the_limitations_are_full():
    item = {"obligation_id": "o", "outcome": FAILS, "rationale": "a", "limitations": ["1", "2", "3"]}
    later = {**item, "outcome": PASSES, "rationale": "long " * 50}
    kept, _ = follow_up.merged(
        {"results": [{"row_id": "r", "obligations": [item]}]}, {"results": [{"row_id": "r", "obligations": [later]}]},
        stands=lambda *_: True, refused=lambda _: False, max_items=3, max_chars=90)
    found = kept["results"][0]["obligations"][0]["limitations"]
    assert found[1:] == ["1", "2; 3"] and len(found[0]) == 90 and follow_up.other_reading(found[0])[0] == PASSES


@pytest.mark.parametrize("role", [ASSESSOR, CHECKER])
@pytest.mark.parametrize("assessed, concluded, taken, noted", [
    ([FAILS, OPEN], FAILS, FAILS, (OPEN, "after")), ([FAILS, PASSES], FAILS, FAILS, (PASSES, "after")),
    ([FAILS, PASSES], OPEN, OPEN, (FAILS, "before")), ([PASSES, OPEN], OPEN, OPEN, None),
    ([PASSES, FAILS], FAILS, FAILS, None), ([OPEN, PASSES], PASSES, PASSES, None),
], ids=lambda value: "-".join(value) if isinstance(value, list) else "")
def test_the_staged_flow_merges_its_two_assessments_alike(case, tmp_path, role, assessed, concluded, taken, noted):
    boundary, package, settings = case
    first = questions(case)[0]
    counts, conclusions = {}, []

    def infer(request, **_):
        stage, rows = request.task_input.get("review_stage"), {package["row_id"]: "Named source."}
        shape = {"schema": STAGE_SCHEMA, "action": stage}
        if stage == "consider":
            return ModelResult({**shape, "questions": rows}, served_model=request.model)
        if stage == "elaborate":
            return ModelResult({**shape, "criteria": rows, "requests": [
                {"source_identity": reference["source_identity"], "locator": reference["locator"]}
                for reference in (item["reference"] for item in package["evidence_references"])]},
                served_model=request.model)
        own = {item["obligation_id"]: item["evidence_ids"][0] for item in package["proof_obligations"]
               if item["supported"] and item["obligation_id"] in scope(request)}
        mine = request.role == role and first in own
        if stage == "assess":
            turn = counts[request.role, first in own] = counts.get((request.role, first in own), 0) + 1
            return ModelResult({**shape, "assessments": {package["row_id"]: {identity: {
                "outcome": FAILS if not mine else assessed[turn - 1] if identity == first else OPEN,
                "basis": MISSING[0] if mine and identity != first and turn == 1 else f"basis {turn}",
                "evidence_ids": [evidence]} for identity, evidence in own.items()}}}, served_model=request.model)
        if mine:
            conclusions.append(request.transcript[-1]["assessments"][package["row_id"]][first])
        proposal = answer(request).proposal
        for item in proposal["results"][0]["obligations"]:
            cited, item["contradictory"] = item["contradictory"], []
            item["outcome"] = FAILS if not mine else concluded if item["obligation_id"] == first else OPEN
            if item["outcome"] == FAILS:
                item["contradictory"] = cited
            elif item["outcome"] == PASSES:
                item["supporting"] = cited
        return ModelResult(proposal, served_model=request.model)

    result = run((boundary, package, replace(settings, review_flow=ReviewFlow.STAGED, max_turns=8)), tmp_path, infer)
    assert counts[role, True] == 2
    conclusion, = conclusions
    assert conclusion["outcome"] == (FAILS if FAILS in assessed else assessed[-1])
    item = first_answer(case, result["worker" if role == ASSESSOR else "independent_review"])
    assert item["outcome"] == taken
    said = [text for text in item["limitations"] if text.startswith(follow_up.SAID)]
    assert said == ([f"The same model said {noted[0]} {noted[1]} it had read more source: "
                                    f"basis {2 if noted[1] == 'after' else 1}"] if noted else [])


BY_CALLER = "Its caller show_name limits the name first."


@pytest.fixture
def called(accepted, settings):
    """The same case where a program store knows one caller of the first function."""
    text = LISTED + "\n\ndef show_name(cursor, name):\n    return lookup_0(cursor, name[:8])\n"
    given = accepted({"app.py": SOURCE, "names.py": text})
    first, other = given.files
    boundary, package, settings = four_questions(given, [first], settings)
    package["expansion_identities"] = [other.identity]
    identity = next(item for item in package["proof_obligations"] if item["supported"])["evidence_ids"][0]
    record = next(item for item in package["evidence_references"] if item["evidence_id"] == identity)
    record["source_subject"] = {**record["source_subject"], "language": C_CPP}
    record_of = next(row for row in given.rows if row["identity"] == other.identity)
    line = text.splitlines().index("def show_name(cursor, name):") + 1
    package[KNOWN_CALLERS] = {identity: [of_calls("lookup_0", [{
        "name": "show_name", "identity": other.identity, "path": "names.py", "line": line + 1, "lines": [line, line + 1],
        "match": "exact", "file_sha256": record_of["location"]["file_sha256"]}], because=(), limits=(), builds=())]}
    return boundary, package, replace(settings, cannot_verify_review_share=0.0, max_turns=4, max_assessor_rounds=3)


def on_caller(case, plan, calls=None, *, rationale=BY_CALLER):
    """Answers to the first question only, all with the caller as the reason; the other questions stay open."""
    inner = says(case, plan, calls)

    def infer(request, **options):
        found = inner(request, **options)
        for row in found.proposal["results"]:
            for item in row["obligations"]:
                item["rationale"] = rationale if item["obligation_id"] == questions(case)[0] else "Unknown"
        return found
    return infer


def given_to(case, role_result):
    (answers,) = role_result["answered_by"].values()
    return answers[questions(case)[0]].get("callers_given")


def test_a_pass_on_a_caller_gets_its_code_before_it_counts(called, tmp_path):
    calls = []
    infer = on_caller(called, {ASSESSOR: [PASSES], CHECKER: [PASSES]}, calls)
    result = run(called, tmp_path, infer)
    assert [call.role for call in calls if questions(called)[0] in scope(call)] == [ASSESSOR, ASSESSOR, CHECKER]
    assert "def show_name" not in json.dumps(calls[0].transcript) and "def show_name" in json.dumps(calls[1].transcript)
    assert final(called, result)["final_outcome"] == PASSES
    line = called[1][KNOWN_CALLERS].popitem()[1][0]["callers"][0]["line"]
    assert [given_to(called, result[name]) for name in ("worker", "independent_review")] == [[f"names.py:{line}"]] * 2


def test_a_pass_whose_callers_stay_unread_is_open_and_names_them(called, tmp_path):
    answers = on_caller(called, {ASSESSOR: [PASSES], CHECKER: [PASSES]})

    def infer(request, **options):
        if request.transcript:
            raise ModelOutputError("no usable answer")
        return answers(request, **options)

    result = run(called, tmp_path, infer)
    assert first_answer(called, result["worker"])["outcome"] == PASSES and given_to(called, result["worker"]) == []
    item = final(called, result)
    assert item["final_outcome"] == OPEN and any(relied_on.NO_CODE in gap and "show_name" in gap for gap in item["gaps"])


@pytest.mark.parametrize("outcome, rationale", [(FAILS, BY_CALLER), (PASSES, "It limits the name itself.")])
def test_no_turn_is_spent_when_no_pass_rests_on_the_caller(called, tmp_path, outcome, rationale):
    calls = []
    infer = on_caller(called, {ASSESSOR: [outcome], CHECKER: [outcome]}, calls, rationale=rationale)
    result = run(called, tmp_path, infer)
    assert [call.role for call in calls if questions(called)[0] in scope(call)] == [ASSESSOR, CHECKER]
    assert first_answer(called, result["worker"])["outcome"] == outcome


def test_a_kept_answer_counts_with_what_it_had(called, tmp_path):
    result = run(called, tmp_path, on_caller(called, {ASSESSOR: [OTHER, PASSES], CHECKER: [OPEN]}))
    assert first_answer(called, result["worker"])["outcome"] == OTHER and given_to(called, result["worker"]) == []


def test_a_saved_answer_keeps_what_it_had_and_an_older_one_gets_it_from_its_lookups(called, tmp_path):
    result = run(called, tmp_path, on_caller(called, {ASSESSOR: [PASSES], CHECKER: [PASSES]}))
    calls = []
    again = run(called, tmp_path, on_caller(called, {}, calls))
    assert calls == [] and final(called, again)["final_outcome"] == PASSES
    receipt = tmp_path / result["worker"]["receipt"]
    receipt.chmod(0o600)
    receipt.write_text(json.dumps({key: value for key, value in json.loads(receipt.read_bytes()).items() if key != "callers_given"}))
    older = run(called, tmp_path, on_caller(called, {}, calls))
    assert calls == [] and final(called, older)["final_outcome"] == PASSES
    boundary, package, settings = called
    worker, first = result["worker"], questions(called)[0]
    part = Part((package,), batching.assemble([package]), 0, True)

    def before(**changes):
        cached = {"review_flow": "direct", "looked_up": worker["looked_up"], **changes}
        return assessment._callers_given_before(cached, part, boundary.resolver, settings)[package["row_id"]][first]

    assert before() == given_to(called, worker) != []
    assert before(looked_up=[]) == before(answered_in_turn={package["row_id"]: {first: 1}}) == before(review_flow="staged") == []
    own = next(row for row in boundary.rows if row["identity"] == boundary.files[1].identity)["location"]
    locator = {"kind": "source", "path": own["path"], "file_sha256": own["file_sha256"], "lines": [1, own["end_line"]],
               "source_custody": own.get("producer_location")}
    assert before(looked_up=[{"component_id": "api", "source_identity": boundary.files[1].identity, "obligation_ids": [first],
                              "locator": locator}]) == before()


def test_a_failing_disk_is_no_caller_that_was_not_given(called, monkeypatch):
    boundary, package, settings = called
    path = next(row["location"]["path"] for row in boundary.rows if row["identity"] == boundary.files[1].identity)
    cached = {"looked_up": [{"component_id": "api", "source_identity": boundary.files[1].identity, "locator": {"path": path}}]}

    def broken(*_, **__):
        raise OSError("the disk doesn't answer")

    monkeypatch.setattr(type(boundary.resolver), "materialize", broken)
    with pytest.raises(OSError, match="doesn't answer"):
        assessment._callers_given_before(
            cached, Part((package,), batching.assemble([package]), 0, True), boundary.resolver, settings)


def test_a_third_model_that_passes_on_the_caller_it_read_keeps_the_dispute(called, tmp_path):
    calls = []
    infer = on_caller(called, {ASSESSOR: [FAILS], CHECKER: [FAILS], THIRD: [PASSES]}, calls)
    result = run(called, tmp_path, infer, failure_profile={**REVIEWER, "model": THIRD})
    assert "def show_name" in json.dumps([call.transcript for call in calls if asked_as(call) == THIRD])
    item = final(called, result)
    assert item["disposition"] == result["results"][0]["verification_status"] == "dissent"


@pytest.mark.parametrize("second", [PASSES, OTHER])
def test_the_staged_flow_reads_the_callers_too(called, tmp_path, second):
    boundary, package, settings = called
    first, stages = questions(called)[0], []

    def infer(request, **_):
        stage, rows = request.task_input.get("review_stage"), {package["row_id"]: "Named source."}
        shape = {"schema": STAGE_SCHEMA, "action": stage}
        stages.append((request.role, stage))
        if stage == "consider":
            return ModelResult({**shape, "questions": rows})
        if stage == "elaborate":
            return ModelResult({**shape, "criteria": rows, "requests": [
                {"source_identity": item["reference"]["source_identity"], "locator": item["reference"]["locator"]}
                for item in package["evidence_references"]]})
        own = {item["obligation_id"]: item["evidence_ids"][0] for item in package["proof_obligations"]
               if item["supported"] and item["obligation_id"] in scope(request)}
        outcome = PASSES if request.role == ASSESSOR and stages.count((ASSESSOR, "assess")) == 1 else second
        if stage == "assess":
            return ModelResult({**shape, "assessments": {package["row_id"]: {identity: {
                "outcome": outcome if identity == first else OPEN, "basis": BY_CALLER if identity == first else "Unknown",
                "evidence_ids": [evidence]} for identity, evidence in own.items()}}})
        proposal = answer(request).proposal
        for item in proposal["results"][0]["obligations"]:
            cited, item["contradictory"] = item["contradictory"], []
            item["rationale"] = BY_CALLER
            item["outcome"] = outcome if item["obligation_id"] == first else OPEN
            item["supporting"] = cited if item["obligation_id"] == first else []
        return ModelResult(proposal)

    staged = boundary, package, replace(settings, review_flow=ReviewFlow.STAGED, max_turns=8)
    result = run(staged, tmp_path, infer)
    assert stages.count((ASSESSOR, "assess")) == 2 and given_to(called, result["worker"])
    assert final(called, result)["final_outcome"] == second
    asked = len(stages)
    assert final(called, run(staged, tmp_path, infer))["final_outcome"] == second and len(stages) == asked
