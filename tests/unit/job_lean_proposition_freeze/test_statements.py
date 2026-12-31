"""How a claim gets a frozen statement, or why it gets none."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
import json
from pathlib import Path
import re
from typing import Any

from jsonschema import Draft202012Validator
import pytest

from appsec_review.inference import ModelResult
from appsec_review.jobs.artifacts import (
    LEAN_FREEZE_ROUND_ITEMS,
    LEAN_FROZEN_PROPOSITION,
    LEAN_PROPOSITION_FREEZE_TOOL_IO,
)
from appsec_review.jobs.job_lean_proposition_freeze import freeze as freezing, job as freeze_job
from appsec_review.jobs.job_lean_proposition_freeze.author import describe_question, read_answer
from appsec_review.jobs.job_lean_proposition_freeze.freeze import candidate_functions
from appsec_review.jobs.job_lean_proposition_freeze.inputs import Component
from appsec_review.jobs.job_lean_proposition_freeze.source import Shown
from appsec_review.lean.determination import mapping
from appsec_review.lean.determination.answering import choose_contracts
from appsec_review.lean.determination.claims import Alert, Claim
from appsec_review.lean.determination.identity import DocumentRef, NamedValue, SourceLocation
from appsec_review.lean.determination.model import ModelManifest, RegisterLayout, RegisterMember
from appsec_review.lean.determination.proposition import Property
from appsec_review.lean.determination.render import NotRendered, describe, read_question
from appsec_review.lean.determination.vocabulary import (
    AssumptionKind,
    ClaimSourceKind,
    FailureClass,
    FormalRole,
    PropertyTemplate,
    RunEnding,
)
from appsec_review.lean.fleet import LEAN_FLEET_ENV
from appsec_review.observability.events import PipelineLog
from appsec_review.observability.telemetry import refusal_fallback_metrics
from tests.unit.lean_determination.examples import FACT, FUNCTIONS, PATH, claim, lead, sha
from tests.unit.lean_determination.refusing import OPUS, ORDER, SETTINGS, Models

from .run import NOTHING_FITS, Bench, Lean, Model, Outcome, answer, said

ROOT = Path(__file__).resolve().parents[3]
WRAPS: dict[str, Any] = {"cwe": "CWE-190", "hint": None, "title": "The size wraps around",
                         "statement": "parse returns a size that is smaller than the exact one."}


def ensures(text: str, **changes: Any) -> dict[str, Any]:
    return answer(template="postcondition", ensures=text, **changes)


def rejecting(reason: str, *names: str) -> Callable[[], Lean]:
    return lambda: Lean(refuse=lambda name, text: reason if name.startswith(names) else None)


def _chooses() -> ModelResult:
    return ModelResult(answer(), input_tokens=900, output_tokens=60)


def test_a_statement_from_a_fallback_model_names_that_model_as_its_author(repository: Bench) -> None:
    target, models = repository.target(), Models(_chooses, (OPUS["model"], ORDER[0]))
    outcome = repository.freeze(target, [claim(target)], models, **SETTINGS)
    assert models.asked == [OPUS["model"], *ORDER[:2]]
    assert all(replace(sent, model=OPUS["model"]) == models.requests[0] for sent in models.requests)
    (tried,) = outcome.row().tries
    assert (tried.result.value, tried.model, tried.refused_by) == ("frozen", ORDER[1], (OPUS["model"], ORDER[0]))
    assert tried.cost.model_calls == 3
    author = outcome.frozen["V-1"].mapping.author
    assert (author.provider, author.model) == ("copilot-sdk", ORDER[1])
    records, _ = PipelineLog(next((repository.root / "runs").iterdir())).read()
    assert refusal_fallback_metrics(records)["by_job"]["job_lean_proposition_freeze"]["answered_by"] == {ORDER[1]: 1}


def test_a_statement_that_every_model_refuses_ends_with_all_of_them_named(repository: Bench) -> None:
    target, models = repository.target(), Models(_chooses, (OPUS["model"], *ORDER))
    outcome = repository.freeze(target, [claim(target)], models, **SETTINGS)
    assert models.asked == [OPUS["model"], *ORDER]
    result = outcome.unfrozen["V-1"]
    assert (result.undecided_reason, outcome.status["terminal_status"]) == ("tool_failure", "COMPLETED_WITH_GAPS")
    assert f"refused by {', '.join(models.asked)}" in result.explanation
    assert [row.refused_by for row in outcome.row().tries] == [tuple(models.asked)]


def test_an_empty_list_keeps_the_refusal_of_the_chosen_model(
        repository: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("appsec_review.lean.asking.resolve_refusal_fallback_models", lambda **_: ())
    target, models = repository.target(), Models(_chooses, (OPUS["model"],))
    outcome = repository.freeze(target, [claim(target)], models, **SETTINGS)
    assert set(models.asked) == {OPUS["model"]} and outcome.frozen == {}
    assert "blocked by content filtering" in outcome.unfrozen["V-1"].explanation
    assert all(not row.refused_by for row in outcome.row().tries)


def test_code_writes_the_statement_from_the_choice_and_every_step_is_stored(repository: Bench) -> None:
    target, model, lean = repository.target(), Model([answer()]), Lean()
    outcome = repository.freeze(target, [claim(target)], model, lean)
    assert outcome.status["terminal_status"] == "SUCCEEDED" and outcome.unfrozen == {}
    frozen, row = outcome.frozen["V-1"], outcome.row()
    assert frozen.statement.module in lean.compiled and row.record == frozen.ref
    assert frozen.mapping.author.name == "statement-author" and frozen.mapping.author.model
    assert (row.cost.model_calls, row.cost.input_tokens, row.cost.output_tokens) == (1, 900, 60)
    (once,) = row.tries
    assert once.folder is not None
    assert outcome.stored(once.folder, "statement.lean") == frozen.statement.source
    assert outcome.stored(once.folder, "answer.json") and outcome.stored(once.folder, "request.json")
    receipts = [path for path in (outcome.folder / LEAN_PROPOSITION_FREEZE_TOOL_IO.name).rglob("receipt.json")]
    assert receipts and all(json.loads(path.read_text())["schema"] == LEAN_PROPOSITION_FREEZE_TOOL_IO.schema
                            for path in receipts)


@pytest.mark.parametrize("changes, settings, lean, reason, text, status", [
    ({"cwe": "CWE-862", "hint": None}, {}, Lean, "rule_not_mapped", "CWE-862 has no template", "SUCCEEDED"),
    ({"snapshot": None}, {}, Lean, "incomplete_claim", "", "SUCCEEDED"),
    ({}, {"needs": ("readable p",)}, Lean, "property_not_expressible", "", "SUCCEEDED"),
    ({}, {}, rejecting("error: bad model", "Model.t.parse"), "tool_failure",
     "the generated model of parse was rejected by Lean: error: bad model", "COMPLETED_WITH_GAPS"),
    ({}, {}, lambda: Lean(stop="timeout"), "resource_limit", "", "COMPLETED_WITH_GAPS"),
], ids=["no-template", "no-version", "unreadable-condition", "bad-model", "timeout"])
def test_no_model_is_asked_when_no_answer_could_be_used(
        repository: Bench, changes: dict[str, Any], settings: dict[str, Any], lean: Callable[[], Lean], reason: str,
        text: str, status: str) -> None:
    target, model = repository.target(**settings), Model([answer()])
    outcome = repository.freeze(target, [claim(target, **changes)], model, lean())
    result = outcome.unfrozen["V-1"]
    assert model.asked == [] and outcome.frozen == {}
    assert (result.undecided_reason, outcome.status["terminal_status"]) == (reason, status)
    assert text in result.explanation and result.explanation == outcome.row().explanation


def test_without_a_fleet_nothing_runs_on_this_machine(repository: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(LEAN_FLEET_ENV, raising=False)
    target, model = repository.target(), Model([answer()])

    outcome = repository.freeze(target, [claim(target)], model, own_runner=True)

    assert model.asked == [] and outcome.status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert "only on the server fleet" in outcome.unfrozen["V-1"].explanation


@pytest.mark.parametrize("settings, line, reason, text", [
    ({"own": (("odd", "", "Odd"),)}, 3, "tool_failure", "the model manifest entry of read_u16 cannot be used"),
    ({"functions": (FUNCTIONS[0], *(replace(FUNCTIONS[1], unit=unit) for unit in ("b.cpp", "a.cpp"))),
      "scope": ("read_u16",)}, 14, "function_not_in_scope", "no contract function reaches them all: parse in a.cpp, parse in b.cpp"),
], ids=["before-its-callers", "several-versions"])
def test_a_reason_names_the_claimed_code(repository: Bench, settings: dict[str, Any], line: int, reason: str,
                                         text: str) -> None:
    target = replace(repository.target(), **settings)
    reported = claim(target, locations=(SourceLocation(PATH, line),))
    with pytest.raises(NotRendered, match=text) as raised:
        candidate_functions(reported, Component(target.contract, target.manifest, target.graph, target.modules),
                            choose_contracts([target.contract], None))
    assert raised.value.reason == reason


def test_a_target_without_a_contract_is_not_applicable_and_a_missing_model_is_a_gap(repository: Bench) -> None:
    target = repository.target()
    outcome = repository.freeze(target, [claim(target)], contracted=False)
    assert outcome.status["terminal_status"] == "NOT_APPLICABLE"
    assert (outcome.items, outcome.frozen, outcome.unfrozen) == (None, {}, {})
    outcome = repository.freeze(target, [claim(target)], modeled=False)
    assert outcome.status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert outcome.unfrozen["V-1"].undecided_reason == "tool_failure"


def test_the_job_fails_without_a_claim_set(repository: Bench) -> None:
    with pytest.raises(Exception, match="lean_claim_set"):
        repository.freeze(repository.target(), None)


@pytest.mark.parametrize("changes, answers, settings, results, reason", [
    (WRAPS, [ensures("result.toNat = foo"), ensures("result.toNat = n.toNat * 2")], {}, ["refused", "frozen"], None),
    ({}, [{"x": 1}, answer()], {}, ["bad_answer", "frozen"], None),
    ({}, [RuntimeError("down"), answer()], {}, ["model_failed", "frozen"], None),
    ({}, [RuntimeError("down")], {}, ["model_failed"] * 3, "tool_failure"),
    ({}, [answer("read_u16")], {}, ["bad_answer"] * 3, "tool_failure"),
    ({}, [NOTHING_FITS], {}, ["no_property"], "property_not_expressible"),
    (WRAPS, [answer()], {"max_statement_tries": 2}, ["refused"] * 2, "property_not_expressible"),
], ids=["expression", "unreadable", "recovers", "down", "other-function", "nothing-fits", "wrong-template"])
def test_every_try_is_recorded_and_their_number_is_limited(
        repository: Bench, changes: dict[str, Any], answers: list[Any], settings: dict[str, Any], results: list[str],
        reason: str | None) -> None:
    target, model = repository.target(), Model(answers)
    outcome = repository.freeze(target, [claim(target, **changes)], model, **settings)
    row = outcome.row()
    assert ([item.result for item in row.tries], row.undecided_reason) == (results, reason)
    assert len(model.asked) == len(results) == row.cost.model_calls
    assert ("V-1" in outcome.frozen) == (reason is None) != ("V-1" in outcome.unfrozen)


def test_every_model_call_is_in_the_telemetry_of_the_run_before_it_ends(repository: Bench) -> None:
    logs = repository.root / "runs"

    def events() -> list[dict[str, Any]]:
        (log,) = logs.glob("*/data/logs/pipeline.jsonl")
        rows = [json.loads(line) for line in log.read_text("utf-8").splitlines()]
        return [row for row in rows if row["event_type"].startswith("MODEL_CALL_")]

    def second(_request: Any) -> dict[str, Any]:
        assert [row["event_type"] for row in events()] == [
            "MODEL_CALL_STARTED", "MODEL_CALL_COMPLETED", "MODEL_CALL_STARTED"]
        return answer()

    target = repository.target()
    repository.freeze(target, [claim(target)], Model([RuntimeError("down"), second]))
    failed, done = (row for row in events() if row["event_type"] == "MODEL_CALL_COMPLETED")
    assert {row["job_id"] for row in (failed, done)} == {freeze_job.JOB_ID} and done["attempt_id"] == "attempt_0001"
    assert (failed["details"]["terminal_status"], failed["details"]["output_tokens"]) == ("FAILED", None)
    assert (done["details"]["terminal_status"], done["details"]["output_tokens"]) == ("SUCCEEDED", 60)


def test_after_lean_rejects_a_statement_only_its_expression_may_change(repository: Bench) -> None:
    target = repository.target()
    model = Model([ensures("result.toNat = n.toNat * 2"),
                   answer(template="bounded_output", measure="result.toNat", bound="n.toNat"),
                   ensures("result.toNat = n.toNat * 2", may_throw=True),
                   ensures("result.toNat = n.toNat * 3")])
    lean = Lean(refuse=lambda name, text: "error: no such term" if name.startswith("Determination")
                and "(3 : Int)" not in text else None)
    outcome = repository.freeze(target, [claim(target, **WRAPS)], model, lean, max_statement_tries=4)
    assert [row.result for row in outcome.row().tries] == ["compile_failed", "refused", "refused", "frozen"]
    assert "n.toNat * 3" in str(outcome.frozen["V-1"].property.ensures)
    second = model.asked[1].summary
    assert second["fixed"]["template"] == "postcondition"
    assert second["fixed"]["may_throw"] is second["fixed"]["may_abort"] is False
    assert "error: no such term" in json.dumps(second["rejected_answers"])


@pytest.mark.parametrize("excludes, problem", [
    ({}, "assumptions must answer every ID in answer_for of parse, and leaves out caller-length"),
    ({"caller-length": True, "caller-size": True}, "assumptions names caller-size, which the task does not list"),
], ids=["missing", "unknown"])
def test_the_author_has_to_say_of_each_condition_whether_it_excludes_the_reported_input(
        repository: Bench, excludes: dict[str, bool], problem: str) -> None:
    target = repository.target()
    model = Model([answer(assumptions=said(excludes)), answer(assumptions=said({"caller-length": True}))])
    outcome = repository.freeze(target, [claim(target)], model)
    first, second = outcome.row().tries
    assert (first.result, second.result) == ("bad_answer", "frozen") and problem in first.explanation
    assert problem in " ".join(model.asked[1].repair_errors)
    assert outcome.frozen["V-1"].disputed_assumption_ids == ("caller-length",)


def test_an_assumption_the_source_cannot_settle_is_named_only_when_it_excludes_the_finding(repository: Bench) -> None:
    target = repository.target()
    given = target.contract
    alone = replace(FACT, assumption_id="one-thread", kind=AssumptionKind.CONCURRENCY, formal_role=FormalRole.AMBIENT,
                    lean_expr=None)
    contract = replace(given, assumptions=(*given.assumptions, alone))
    question = describe_question(claim(target), Component(contract, target.manifest, target.graph, target.modules),
                                 {"parse": ("parse",)}, (), Shown((), ()))
    (offered,) = question["functions"]
    assert offered["answer_for"] == ["caller-length"] and "one-thread" in offered["also_assumes"]
    for excludes in (True, False):
        raw = answer(assumptions=said({"one-thread": excludes, "caller-length": False}))
        read, problems = read_answer(raw, question, ROOT)
        assert read is not None and problems == ()
        assert read.disputed_assumption_ids == (("one-thread",) if excludes else ())
        assert ("one-thread" in dict(read.assumptions)) == excludes


def test_the_author_sees_the_members_of_a_structure_in_a_register(repository: Bench) -> None:
    target = repository.target()
    plain = describe_question(claim(target), Component(target.contract, target.manifest, target.graph, target.modules),
                              {"parse": ("parse",)}, (), Shown((), ()))
    members = (RegisterMember("value", "int", 0, 4, True), RegisterMember("ok", "bool", 4, 1, False))
    manifest = replace(target.manifest, functions=tuple(
        replace(row, result_type="Held 8", registers=(RegisterLayout(None, 8, members),))
        if row.function_id == "parse" else row for row in target.manifest.functions))
    question = describe_question(claim(target), Component(target.contract, manifest, target.graph, target.modules),
                                 {"parse": ("parse",)}, (), Shown((), ()))
    assert question["functions"][0].pop("structures_in_registers") == [{"of": "result", "members": [
        {"name": "value", "source_type": "int", "size": 4, "part_of_a_union": True},
        {"name": "ok", "source_type": "bool", "size": 1}]}]
    extra = question["memory_facts"][len(plain["memory_facts"]):]
    assert [item["write"] for item in extra] == ["x.m.toNat or x.m.toInt", "is_set(x.m) or is_set(x)"]
    assert "structures_in_registers" not in plain["functions"][0]
    assert question["memory_facts"][:len(plain["memory_facts"])] == plain["memory_facts"]


@pytest.mark.parametrize("result, named", [("Fp 64", "result"), ("(Bool × Fp 64)", "result.2")])
def test_the_author_learns_what_can_be_said_about_a_returned_double(repository: Bench, result: str, named: str) -> None:
    target = repository.target()
    manifest = replace(target.manifest, functions=tuple(
        replace(row, result_type=result) if row.function_id == "parse" else row for row in target.manifest.functions))

    def offered(shown: ModelManifest) -> dict[str, list[str]]:
        component = Component(target.contract, shown, target.graph, target.modules)
        question = describe_question(claim(target), component, {"parse": ("parse",)}, (), Shown((), ()))
        return {row["write"]: row["x"] for row in question["memory_facts"] if "x" in row}

    assert offered(target.manifest) == {}
    assert offered(manifest) == {"finite(x)": [named], "nan(x)": [named], "trunc(x)": [named]}
    stated = Property(PropertyTemplate.POSTCONDITION, f"¬nan({named}) ∧ (finite({named}) → trunc({named}) ≤ 100)")
    parse = manifest.function("parse")
    assert parse is not None and read_question(stated, parse, target.contract, manifest).result == result


def test_after_lean_rejects_a_statement_the_same_conditions_exclude_the_finding(repository: Bench) -> None:
    target, model = repository.target(), Model([
        ensures("result.toNat = n.toNat * 2", assumptions=said({"caller-length": True})),
        ensures("result.toNat = n.toNat * 3")])
    outcome = repository.freeze(target, [claim(target, **WRAPS)], model, rejecting("error: no such term",
                                                                                   "Determination")(),
                                max_statement_tries=2)
    assert [row.result for row in outcome.row().tries] == ["compile_failed", "refused"]
    assert model.asked[1].summary["fixed"]["assumptions"] == said({"caller-length": True})
    assert "assumptions" in outcome.row().tries[1].explanation


def test_a_claim_whose_statement_never_compiles_is_undecided(repository: Bench) -> None:
    target = repository.target()
    outcome = repository.freeze(target, [claim(target)], Model([answer()]), rejecting("error: no", "Determination")())
    assert [row.result for row in outcome.row().tries] == ["compile_failed"] * 3 and outcome.frozen == {}
    assert outcome.unfrozen["V-1"].explanation == "Lean rejected the statement: error: no"


@pytest.mark.parametrize("option, title, reason", [
    ("may_throw", "An uncaught exception ends the server", "property_not_expressible"),
    ("may_abort", "A failed assertion ends the server", "stop_not_accepted")])
def test_an_end_is_not_accepted_when_the_finding_is_about_it(repository: Bench, option: str, title: str,
                                                             reason: str) -> None:
    target = repository.target(ends=("abort",))
    model = Model([answer(**{option: True}), answer(**{option: True}), answer()])
    outcome = repository.freeze(target, [claim(target, title=title)], model)
    assert [(row.result, getattr(row, option)) for row in outcome.row().tries] == [
        ("refused", True), ("refused", True), ("frozen", False)]
    first, second, frozen = outcome.row().tries
    assert (first.refusal, second.refusal, frozen.refusal) == (reason, "property_not_expressible", None)
    assert model.asked[1].summary["fixed"] == {option: False}
    assert getattr(outcome.frozen["V-1"].property, option) is False


def test_a_stop_can_be_accepted_when_the_finding_is_about_something_else(repository: Bench) -> None:
    target = repository.target(ends=("abort",))
    outcome = repository.freeze(target, [claim(target)], Model([answer(may_abort=True)]))
    assert outcome.frozen["V-1"].property.may_abort
    assert [(row.may_throw, row.may_abort) for row in outcome.row().tries] == [(False, True)]


@pytest.mark.parametrize("described, results", [
    ("returns; requires initialized(arg2, arg3.toNat)", ["refused", "frozen"]),
    ("returns; requires readable(arg2, arg3.toNat)", ["refused"]),
], ids=["another-statement-fits", "the-contract-says-too-little"])
def test_a_finding_about_unset_data_is_asked_again_only_when_another_statement_could_fit(
        repository: Bench, described: str, results: list[str]) -> None:
    target = repository.target(needs=("plain(p, n.toNat)", "plain(out, 8)"),
                               outside=(("send", "i64 (i32, ptr, i64, i32)", described),))
    row = claim(target, cwe="CWE-457", hint=None, title="Bytes that were never set are sent",
                statement="parse leaves bytes of out uninitialized.")
    both = said({"caller-length": False, "external:send": False})
    model = Model([ensures(text, assumptions=both) for text in (
        "result.toNat = n.toNat", "result.toNat = 0 → initialized(out, 8)")])
    outcome = repository.freeze(target, [row], model)
    first = outcome.row().tries[0]
    assert ([item.result for item in outcome.row().tries], first.refusal) == (results, "unset_data_not_covered")
    offered = [fact["write"] for fact in model.asked[0].summary["memory_facts"]]
    assert "every(i, n, C)" in offered and "total(i, n, E) or total(i, n, E if C)" in offered


def test_a_wrong_accepted_exception_that_no_word_gives_away_is_left_to_the_statement_check(repository: Bench) -> None:
    """The finding is the exception itself, in words the statement library does not look for.

    The statement is wrong for it, and only the statement check can say so. It must therefore be told
    what the statement leaves out.
    """
    target = repository.target()
    row = claim(target, cwe="CWE-190", hint=None, title="One bad packet stops the service",
                statement="A short packet makes parse unwind out of the request loop, and no later packet is served.")
    outcome = repository.freeze(target, [row], Model([ensures("result.toNat = n.toNat", may_throw=True)]))
    frozen = outcome.frozen["V-1"]
    assert frozen.property.may_throw
    reading = "\n".join(describe(frozen, row, target.contract, target.manifest).lines)
    assert "Any exception that leaves the function is accepted" in reading
    assert "If the finding is about the exception itself" in reading


def test_a_claim_that_names_no_failure_keeps_the_first_one_that_was_stated(repository: Bench) -> None:
    target, kinds = repository.target(), {**READS, "failure_classes": ["out_of_bounds"]}
    model = Model([answer(), ensures("result.toNat = foo", claimed_failure="parse reads past the end", **kinds),
                   answer(claimed_failure="parse returns too much", **kinds)])
    outcome = repository.freeze(target, [lead(target)], model)
    assert [row.result for row in outcome.row().tries] == ["bad_answer", "refused", "frozen"]
    assert model.asked[2].summary["fixed"] == {"claimed_failure": "parse reads past the end",
                                               "failure_classes": ["out_of_bounds"]}
    assert outcome.frozen["V-1"].mapping.derived_failure == "parse reads past the end"


UNNAMED: dict[str, Any] = {"cwe": None, "hint": None, "statement": "parse reads past the end of a short packet."}
READS: dict[str, Any] = {"error_kinds": ["out_of_bounds_read"]}


def named(*classes: str, **changes: Any) -> dict[str, Any]:
    return answer(failure_classes=list(classes), **{**READS, **changes})


def test_a_finding_without_a_known_rule_is_stated_for_the_failures_that_the_author_names(repository: Bench) -> None:
    target, model = repository.target(), Model([named("out_of_bounds")])
    outcome = repository.freeze(target, [claim(target, **UNNAMED)], model)
    assert [row.result for row in outcome.row().tries] == ["frozen"]
    assert outcome.frozen["V-1"].mapping.failure_classes == (FailureClass.OUT_OF_BOUNDS,)
    asked = model.asked[0].summary["failure_classes"]
    assert {row["failure_class"] for row in asked["choose_from"]} == set(FailureClass)
    assert asked["how_to_name"] and all(row["means"] for row in asked["choose_from"])


@pytest.mark.parametrize("cwe, given", [
    (None, answer(failure_classes=["endless_loop"])),
    ("CWE-835", answer()),
], ids=["named", "rule"])
def test_a_finding_about_a_call_that_never_ends_gets_a_statement_that_can_only_dismiss_it(
        repository: Bench, cwe: str | None, given: dict[str, Any]) -> None:
    target, model = repository.target(), Model([given])
    row = claim(target, cwe=cwe, hint=None, title="A call may not end", statement="parse never returns for some packets.")
    outcome = repository.freeze(target, [row], model)
    frozen = outcome.frozen["V-1"]
    assert (frozen.claimed_error_kinds, frozen.claimed_endings) == ((), (RunEnding.NEVER_ENDS,))
    assert any("dismiss the finding, but not confirm it" in line for line in frozen.reading)
    assert "A proof can then dismiss the finding, but no run can confirm it." in model.asked[0].guidance


@pytest.mark.parametrize("given, result, reason, said", [
    (named("resource_not_released"), "refused", "release_not_modeled", "resource_not_released"),
    (named("out_of_bounds", "resource_not_released"), "refused", "release_not_modeled", "resource_not_released"),
    ({**NOTHING_FITS, "failure_classes": ["resource_not_released"]}, "no_property", "release_not_modeled",
     "resource_not_released"),
    (named("injection"), "refused", "failure_not_covered", "injection"),
    (named(), "refused", "no_claimed_failure", "no failure"),
    ({**NOTHING_FITS, "failure_classes": []}, "no_property", "no_claimed_failure", "no failure"),
], ids=["leak", "one-of-two", "leak-no-property", "injection", "none", "none-no-property"])
def test_a_finding_whose_failures_no_statement_covers_ends_without_another_try(
        repository: Bench, given: dict[str, Any], result: str, reason: str, said: str) -> None:
    target, model, lean = repository.target(), Model([given]), Lean()
    outcome = repository.freeze(target, [claim(target, **UNNAMED)], model, lean)
    row = outcome.row()
    assert ([item.result for item in row.tries], row.undecided_reason) == ([result], reason)
    assert said in outcome.unfrozen["V-1"].explanation and outcome.frozen == {}
    assert len(model.asked) == 1


@pytest.mark.parametrize("changes, wrong", [
    (UNNAMED, answer(**READS)),
    (UNNAMED, named("bad_luck")),
    (UNNAMED, NOTHING_FITS),
    ({}, answer(failure_classes=["out_of_bounds"])),
], ids=["missing", "unknown", "no-property", "not-asked"])
def test_the_failures_have_to_be_named_exactly_when_the_task_asks(
        repository: Bench, changes: dict[str, Any], wrong: dict[str, Any]) -> None:
    target = repository.target()
    model = Model([wrong, named("out_of_bounds") if changes else answer()])
    outcome = repository.freeze(target, [claim(target, **changes)], model)
    assert [row.result for row in outcome.row().tries] == ["bad_answer", "frozen"]
    assert ("failure_classes" in model.asked[0].summary) == bool(changes)


@pytest.mark.parametrize("first, results", [
    (named("out_of_bounds", "resource_not_released", assumptions=[]), ["bad_answer", "refused"]),
    (named("resource_not_released", "bad_luck"), ["bad_answer", "refused"]),
], ids=["unanswered-assumption", "unknown-class"])
def test_a_later_answer_cannot_drop_a_failure(repository: Bench, first: dict[str, Any], results: list[str]) -> None:
    target, model = repository.target(), Model([first, named("out_of_bounds")])
    outcome = repository.freeze(target, [claim(target, **UNNAMED)], model)
    row = outcome.row()
    assert ([item.result for item in row.tries], row.undecided_reason) == (results, "release_not_modeled")


def test_a_statement_that_does_not_cover_a_named_failure_can_be_chosen_again(repository: Bench) -> None:
    target = repository.target()
    model = Model([ensures("result.toNat \u2264 n.toNat", failure_classes=["out_of_bounds"]), named()])
    outcome = repository.freeze(target, [claim(target, **UNNAMED)], model)
    assert [row.result for row in outcome.row().tries] == ["refused", "frozen"]
    assert model.asked[1].summary["fixed"]["failure_classes"] == ["out_of_bounds"]
    assert "out_of_bounds" in model.asked[1].summary["rejected_answers"][0]["why"]


def test_the_statement_library_refuses_a_statement_whose_failures_got_lost(
        repository: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    """The job checks the author's answer itself. This is the check behind it."""
    target, model, lean = repository.target(), Model([named("out_of_bounds")]), Lean()
    monkeypatch.setattr(freezing, "freeze", lambda claim, choice, *model_of: mapping.freeze(
        claim, replace(choice, failure_classes=()), *model_of))
    outcome = repository.freeze(target, [claim(target, **UNNAMED)], model, lean)
    assert (outcome.frozen, outcome.row().undecided_reason) == ({}, "no_claimed_failure")
    assert {(row.result, row.statement_sha256) for row in outcome.row().tries} == {("refused", None)}


def test_the_author_sees_the_finding_and_nothing_that_suggests_an_outcome(repository: Bench) -> None:
    target = repository.target()
    hidden = Alert("CodeQL", "2.20.0", "secret-suite", (), "secret-category", "cpp/overrun-write",
                   "Overrun", "error", (NamedValue("primary", "secret-print"),), "https://example.test/secret", True, ())
    rows = [claim(target, claim_id="secret-1", source_id="secret-list", source_finding_id="secret-finding",
                  upstream_state="secret-state", upstream_refs=(DocumentRef("secret-ref", sha("ref")),)),
            claim(target, claim_id="secret-2", source_id="secret-sarif", source_kind=ClaimSourceKind.SARIF,
                  title="Another", alert=hidden)]
    model = Model([answer()])
    repository.freeze(target, rows, model)
    shown = [json.dumps(row.summary) for row in model.asked]
    assert len(shown) == 2 and all("parse reads one byte past a short packet." in row for row in shown)
    for word in ("secret", "suppressed", "2.20.0", "a" * 40, "confirmed", "refuted", "undecided", "vulnerability_list"):
        assert not any(word in row for row in shown), word


def test_the_author_is_not_shown_inputs_that_the_source_does_not_have(repository: Bench) -> None:
    target, model = repository.target(own=(("fuel", "limit on loop iterations", "Nat"),)), Model([answer()])
    assert "V-1" in repository.freeze(target, [claim(target)], model).frozen
    shown = model.asked[0].summary["functions"]
    assert shown and all([part["name"] for part in row["parameters"]] == ["p", "n", "out", "cap"] for row in shown)


def test_one_broken_claim_does_not_stop_the_others(repository: Bench) -> None:
    target = repository.target()

    def reply(request: Any) -> dict[str, Any]:
        if "number 2" in json.dumps(request.summary):
            raise RuntimeError("down")
        return answer()

    rows: list[Claim] = [claim(target, claim_id=f"V-{number}", source_finding_id=f"V-{number}", title=f"number {number}")
                         for number in range(1, 6)]
    outcome = repository.freeze(target, rows, Model([reply]), workers=4)
    assert outcome.items is not None and [row.claim.id for row in outcome.items.claims] == [row.claim_id for row in rows]
    assert set(outcome.frozen) == {"V-1", "V-3", "V-4", "V-5"} and set(outcome.unfrozen) == {"V-2"}
    assert outcome.unfrozen["V-2"].undecided_reason == "tool_failure"
    assert len({row.ref.sha256 for row in outcome.frozen.values()}) == 4


def _loses_a_record(folder: Path, document: dict[str, Any]) -> None:
    next((folder / LEAN_FROZEN_PROPOSITION.name).glob("*.json")).unlink()


def _changes_the_items(folder: Path, document: dict[str, Any]) -> None:
    path = folder / LEAN_FREEZE_ROUND_ITEMS.name / LEAN_FREEZE_ROUND_ITEMS.pattern
    path.write_text(json.dumps({**document, "claims": []}))


def _renames_a_record(folder: Path, document: dict[str, Any]) -> None:
    path = next((folder / LEAN_FROZEN_PROPOSITION.name).glob("*.json"))
    path.rename(path.with_name(f"{sha('other')}.json"))


@pytest.mark.parametrize("damage, error", [
    (_loses_a_record, "a claim does not have exactly one record"),
    (_changes_the_items, "the round items changed after they were written"),
    (_renames_a_record, "is not named after its record"),
], ids=["lost", "changed", "renamed"])
def test_incomplete_or_changed_output_is_not_published(
        repository: Bench, monkeypatch: pytest.MonkeyPatch, damage: Callable[[Path, dict[str, Any]], None],
        error: str) -> None:
    publish = freeze_job._publish

    def damaged(unit: Any, *rest: Any) -> dict[str, Any]:
        document = publish(unit, *rest)
        damage(unit.job.output_dir(LEAN_FROZEN_PROPOSITION).parent, document)
        return document

    monkeypatch.setattr(freeze_job, "_publish", damaged)
    target = repository.target()
    with pytest.raises(ValueError, match=error):
        repository.freeze(target, [claim(target)], Model([answer()]))


def test_the_examples_in_the_guidance_are_valid_answers() -> None:
    schema = json.loads((ROOT / "docs/schemas/lean/lean-statement-choice.schema.json").read_text("utf-8"))
    guidance = (ROOT / "pipeline/skills/lean-statement-choice/SKILL.md").read_text("utf-8")
    examples = re.findall(r"```json\n(.*?)\n```", guidance, re.S)
    assert len(examples) == 4
    for text in examples:
        Draft202012Validator(schema).validate(json.loads(text))
