"""The job from published inputs to checked output: what is run for a claim, and what is decided."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.inference import ModelOutputError
from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_determination import decide
from appsec_review.jobs.job_lean_determination.records import ProofTry
from appsec_review.jobs.job_lean_determination.settings import DeterminationSettings
from appsec_review.jobs.job_lean_determination.tools import ComponentTools
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import Precondition, Program
from appsec_review.lean.determination.counterexample import Assumptions, SearchResult, SensitivityResult
from appsec_review.lean.determination.identity import SourceLocation
from appsec_review.lean.determination.model import ProgramExceptions, UncaughtException, UncaughtReason
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.source_lists import SourceList
from appsec_review.lean.determination.statement_check import index_failures
from appsec_review.observability.events import PipelineLog
from tests.unit.job_lean_determination.run import (
    PROOF,
    TOOLS,
    CompiledTwice,
    Given,
    Writer,
    broken,
    fails,
    finding,
    gives_up,
    passes,
    proves,
    run,
    satisfiable,
    target,
    usable,
    varies,
)
from tests.unit.job_lean_statement_check.scene import BUFFER_SOURCE, buffer_target
from tests.unit.lean_determination.examples import CLAIM_PLACE, FACT, PATH, Target, freeze, native
from tests.unit.lean_determination.refusing import OPUS, ORDER, SETTINGS, Models
from tests.unit.lean_determination.scenes import Scene

NO, UNSURE = V.CheckAnswer.NO, V.CheckAnswer.CANNOT_TELL
SEARCH, VARIANT, PROVE = "counterexample", "sensitivity", "proof"


def two(place: Target) -> Given:
    return Given.of(place, finding(place), finding(place, 2, statement="Another one."))


def one(place: Target | None = None, **answers: V.CheckAnswer) -> Given:
    place = place or target()
    return Given.of(place, finding(place), **answers)


def test_an_accepted_proof_refutes_and_a_failing_input_confirms(tmp_path: Path) -> None:
    done = run(tmp_path, two(target()),
               searched=lambda row, statement: fails(statement) if row.claim_id == "V-2" else passes(statement))
    assert done.decided == {"V-1": ("refuted", None), "V-2": ("confirmed", None)}
    assert done.unit["terminal_status"] == "SUCCEEDED"
    assert done.steps("V-1") == [(SEARCH, "not_found"), (VARIANT, "found"), (PROVE, "found")]
    assert done.steps("V-2") == [(SEARCH, "found")]
    (source,) = done.sources.values()
    constant = done.given.statements[0].statement.constant
    assert f"theorem statement_holds : {constant} :=\n{PROOF}\n" in source.decode()


def test_every_claim_records_what_it_cost(tmp_path: Path) -> None:
    answers = iter(("unsolved goals", None, None))
    done = run(tmp_path, two(target()), refuses=lambda _: next(answers), settings={"workers": 1})
    first, second = done.row("V-1"), done.row("V-2")
    assert (first.cost.model_calls, first.lean.runs) == (2, 4) and min(first.cost.output_tokens, first.cost.container_ms) > 0
    assert (second.cost.model_calls, second.lean.runs) == (0, 3), "the accepted proof of the same statement is checked again"
    assert done.steps("V-2") == [(SEARCH, "not_found"), (VARIANT, "found"), ("rerun", "found")]
    assert done.items.preparation_lean.runs > 0, "compiling the models is no single claim's cost"


@pytest.mark.parametrize("answers, reason, searched", [
    ({"statement": NO}, "statement_not_accepted", False),
    ({"assumption": NO}, "assumption_not_supported", True),
    ({"assumption": UNSURE}, "assumption_not_supported", True),
    ({"assumption": NO, "limits": NO}, "assumption_not_supported", False),
], ids=["statement", "assumption", "unsure", "nothing-left"])
def test_without_a_yes_there_is_no_proof_search(tmp_path: Path, answers: dict[str, V.CheckAnswer], reason: str,
                                                searched: bool) -> None:
    done = run(tmp_path, one(**answers))
    assert done.decided == {"V-1": ("undecided", reason)}
    assert (done.used("search"), done.writer.requests) == (["V-1"] if searched else [], [])
    assert done.row().obstacles


@pytest.mark.parametrize("classes, decided", [
    (None, ("undecided", "failure_class_not_confirmed")),
    ((), ("undecided", "failure_class_not_confirmed")),
    ((V.FailureClass.WRONG_VALUE,), ("undecided", "failure_class_not_confirmed")),
    ((V.FailureClass.OUT_OF_BOUNDS, V.FailureClass.WRONG_VALUE), ("undecided", "failure_not_covered")),
    ((V.FailureClass.OUT_OF_BOUNDS, V.FailureClass.RESOURCE_NOT_RELEASED), ("undecided", "release_not_modeled")),
    ((V.FailureClass.OUT_OF_BOUNDS,), ("confirmed", None)),
], ids=["nobody-asked", "names-nothing", "another", "one-more", "no-statement-for-it", "named"])
def test_a_failing_input_counts_only_once_a_second_agent_has_read_the_finding(
        tmp_path: Path, classes: tuple[V.FailureClass, ...] | None, decided: tuple[str, str | None]) -> None:
    given = Given.unnamed(target())
    done = run(tmp_path, given if classes is None else given.read_as(*classes),
               searched=lambda _, statement: fails(statement))
    assert done.decided == {"V-1": decided}
    assert bool(done.used("search")) is (decided[0] == "confirmed") and not done.writer.requests


def test_the_search_is_told_which_kinds_both_agents_read() -> None:
    given = Given.unnamed(target()).read_as(V.FailureClass.OUT_OF_BOUNDS, V.FailureClass.WRONG_VALUE)
    (row,), place = given.claims, given.target
    comparisons = SimpleNamespace(comparer=None, key=lambda _: ("src/parse.c", "parse"))
    tools: Any = SimpleNamespace(_comparisons=SimpleNamespace(get=lambda: comparisons), ground=SimpleNamespace(
        component=SimpleNamespace(manifest=place.manifest, contract=place.contract),
        state=replace(place.state, failures=index_failures(given.checks))))
    asked = ComponentTools._question(tools, row, given.statements[0])
    assert asked.shared == {V.FailureClass.OUT_OF_BOUNDS}


def test_a_failure_on_inputs_that_may_be_impossible_confirms_nothing(tmp_path: Path) -> None:
    done = run(tmp_path, one(limits=NO), searched=lambda _, statement: fails(statement))
    assert done.decided == {"V-1": ("undecided", "input_limits_not_accepted")} and not done.writer.requests


@pytest.mark.parametrize("within, decided", [(True, ("confirmed", None)), (False, ("undecided", "counterexample_outside_claim"))],
                         ids=["within", "outside"])
def test_a_failure_has_to_keep_to_the_limits_of_its_entry_function(tmp_path: Path, within: bool,
                                                                   decided: tuple[str, str | None]) -> None:
    order = replace(FACT, assumption_id="call-order", kind=V.AssumptionKind.CALLER_OBLIGATION,
                    guarantor=V.Guarantor.CALLER, keepers=None)
    limit = Precondition("ready", "serve fills the buffer first.", "u32(p) ≤ 4", ("call-order",), True)
    done = run(tmp_path, one(target(facts=(order,), on_entry=(limit,))),
               searched=lambda _, statement: fails(statement, satisfies_limits=within))
    assert done.decided == {"V-1": decided} and not done.writer.requests


@pytest.mark.parametrize("missing, reason", [((), "assumption_not_supported"), (("invoke",), "caller_without_source")],
                         ids=["all-shown", "without-source"])
def test_a_failure_from_a_state_that_no_yes_supports_confirms_nothing(tmp_path: Path, missing: tuple[str, ...],
                                                                      reason: str) -> None:
    given = one(assumption=UNSURE)
    lists = (SourceList.of(V.SourceListKind.CALLER_WITHOUT_SOURCE, missing),)
    given = replace(given, checks=tuple(replace(row, lists=lists) if row.subject is V.CheckSubject.ASSUMPTION else row
                                        for row in given.checks))
    done = run(tmp_path, given, searched=lambda _, statement: fails(statement, native(setup=("caller-length",))))
    assert done.decided == {"V-1": ("undecided", reason)} and not done.writer.requests


@pytest.mark.parametrize("said, decided", [("p \u2260 null", ("confirmed", None)),
                                           ("map(p, 64)", ("undecided", "map_order_not_checked"))], ids=["none", "map"])
def test_a_failure_on_a_map_whose_keys_nobody_checked_confirms_nothing(tmp_path: Path, said: str,
                                                                       decided: tuple[str, str | None]) -> None:
    order = replace(FACT, assumption_id="call-order", kind=V.AssumptionKind.CALLER_OBLIGATION,
                    guarantor=V.Guarantor.CALLER, keepers=None)
    table = Precondition("table", "p is the table of sessions.", said, ("call-order",))
    done = run(tmp_path, one(target(facts=(order,), on_entry=(table,))), searched=lambda _, statement: fails(statement))
    assert done.decided == {"V-1": decided} and not done.writer.requests
    assert ("table of parse" in done.results["V-1"].explanation) is (decided[0] == "undecided")


@pytest.mark.parametrize("found", [("rows: std::list<int>",), None], ids=["unknown-state", "not-checked"])
def test_a_failure_with_a_library_object_that_no_program_may_have_confirms_nothing(
        tmp_path: Path, found: tuple[str, ...] | None) -> None:
    done = run(tmp_path, one(), searched=lambda _, statement: fails(statement, replace(native(), unproven_state=found)))
    assert done.decided == {"V-1": ("undecided", "library_state_not_checked")} and not done.writer.requests
    assert ("std::list<int>" in done.results["V-1"].explanation) is (found is not None)


@pytest.mark.parametrize("start, decided", [("parse", ("confirmed", None)),
                                            ("read_u16", ("undecided", "counterexample_not_from_entry"))])
def test_a_failure_in_an_internal_function_has_to_be_reached_from_an_entry_function(
        tmp_path: Path, start: str, decided: tuple[str, str | None]) -> None:
    place = target()
    row = finding(place, locations=(SourceLocation(PATH, 4, 4),))
    given = Given.of(place, row, freezes=partial(freeze, function_id="read_u16"))
    done = run(tmp_path, given, searched=lambda _, statement: fails(
        statement, native(start), site=replace(CLAIM_PLACE, start_line=4, function="read_u16")))
    assert done.bench.entries == {"V-1": ("parse",)}
    assert done.decided == {"V-1": decided}


@pytest.mark.parametrize("ends, decided", [(True, ("confirmed", None)), (False, ("undecided", "exception_may_be_caught"))],
                         ids=["ends-the-program", "caught"])
def test_an_exception_that_a_program_may_catch_confirms_nothing(tmp_path: Path, ends: bool,
                                                                decided: tuple[str, str | None]) -> None:
    caught = UncaughtReason(V.UncaughtKind.HANDLER, "main catches every exception from parse.", PATH, 205)
    answer = UncaughtException("parse", (), ends, () if ends else (caught,))
    place = target(programs=(Program("server", PATH, True, None),),
                   uncaught=(ProgramExceptions("server", PATH, (answer,)),))
    given = Given.of(place, finding(place, locations=(CLAIM_PLACE,)), freezes=partial(
        freeze, claimed_error_kinds=(), claimed_endings=(V.RunEnding.THROWS,)))
    done = run(tmp_path, given, searched=lambda _, statement: fails(
        statement, model_error=None, ending=V.RunEnding.THROWS,
        site=replace(CLAIM_PLACE, start_line=11, end_line=20)))
    assert done.decided == {"V-1": decided} and not done.writer.requests
    assert ends or caught.detail in done.results["V-1"].explanation


def test_an_assumption_that_was_rejected_does_not_hide_a_failure(tmp_path: Path) -> None:
    done = run(tmp_path, one(assumption=NO), searched=lambda _, statement: fails(statement))
    assert done.decided == {"V-1": ("confirmed", None)}


def test_without_a_comparison_a_proof_would_not_count(tmp_path: Path) -> None:
    done = run(tmp_path, one(), without=[A.LEAN_FUNCTION_CORRESPONDENCE, A.LEAN_CORRESPONDENCE_ROUND_ITEMS])
    assert done.decided == {"V-1": ("undecided", "correspondence_missing")} and not done.writer.requests


@pytest.mark.parametrize("found, reason", [
    ({"assumptions": Assumptions.CONTRADICTORY, "satisfiability": None}, "assumptions_not_satisfiable"),
    ({"assumptions": Assumptions.SITUATION_NOT_REACHED}, "assumptions_not_satisfiable"),
    ({"disagreements": ("n = 3: the model returned 0 and the code 7",)}, "correspondence_disagrees"),
    ({"reason": "not modeled: memcpy", "satisfiability": None}, "function_not_modeled"),
    ({"reason": "timeout", "satisfiability": None}, "tool_failure"),
], ids=["contradictory", "not-reached", "disagrees", "not-modeled", "timeout"])
def test_a_search_that_casts_doubt_ends_the_claim(tmp_path: Path, found: dict[str, Any], reason: str) -> None:
    done = run(tmp_path, one(), searched=lambda _, statement: passes(statement, **found))
    assert done.decided == {"V-1": ("undecided", reason)}
    assert not done.used("sensitivity") and not done.writer.requests


@pytest.mark.parametrize("found", [
    {"reason": "not modeled: memcpy", "satisfiability": None}, {"reason": "timeout", "satisfiability": None},
    {"disagreements": ("n = 3: the model returned 0 and the code 7",)}], ids=["not-modeled", "timeout", "disagrees"])
def test_what_rules_out_a_refutation_anyway_is_said_too(tmp_path: Path, found: dict[str, Any]) -> None:
    """Otherwise a reader would think that solving the named problem is enough."""
    done = run(tmp_path, one(assumption=NO), searched=lambda _, statement: passes(statement, **found))
    obstacle, = done.row().obstacles
    assert obstacle.text in done.results["V-1"].explanation and done.results["V-1"].undecided_reason != obstacle.reason


@pytest.mark.parametrize("found, reason, said", [
    ({"unmatched": ("case 3: 1 and 2",)}, "native_result_not_modeled",
     "On 1 inputs whose result the language leaves open"),
    ({"compared": 0, "not_compared": {"the native build has no memcpy": 40}}, "inputs_not_compared",
     "the native build has no memcpy"),
], ids=["matches-no-run", "never-compared"])
def test_nothing_is_refuted_when_no_model_run_shows_what_the_code_does(
        tmp_path: Path, found: dict[str, Any], reason: str, said: str) -> None:
    done = run(tmp_path, one(), searched=lambda _, statement: passes(statement, **found))
    assert done.decided == {"V-1": ("undecided", reason)} and not done.writer.requests
    assert done.results["V-1"].undecided_subject == "parse" and done.unit["undecided"] == {reason: 1}
    assert said in done.row().steps[0].detail


WRONG = {"disagreements": ("n = 3: the model returned 0 and the code 7",)}


def with_facts() -> Target:
    """``parse`` relies on what the functions of the class ``net::Buffer`` keep true."""
    return usable(buffer_target(called=("parse",), scope=("buffer_drop",), proved=False,
                                keepers={"kept_by": ("buffer_add", "buffer_drop", "parse")}))


def beside(place: Target, function_id: str) -> Given:
    """A claim about ``parse`` and one about another function."""
    def frozen(place: Target, row: Claim) -> FrozenProposition:
        return freeze(place, row, function_id="parse" if row.claim_id == "V-1" else function_id)

    line = next(row.start_line for row in place.functions if row.linkage_name == function_id)
    return Given.of(place, finding(place), finding(place, 2, locations=(SourceLocation(PATH, line, line),)),
                    freezes=frozen)


@pytest.mark.parametrize(("place", "function_id", "found"), [
    (target, "parse", WRONG), (target, "parse", {"unmatched": ("case 3: 1 and 2",)}),
    (target, "read_u16", WRONG), (with_facts, "buffer_add", WRONG),
], ids=["same-function", "same-function-unmatched", "called-function", "function-of-a-fact"])
def test_a_wrong_model_refutes_no_other_claim_that_uses_it(
        tmp_path: Path, place: Callable[[], Target], function_id: str, found: dict[str, Any]) -> None:
    done = run(tmp_path, beside(place(), function_id), source=BUFFER_SOURCE, searched=lambda row, statement: passes(
        statement, **(found if row.claim_id == "V-2" else {})))
    assert done.results["V-2"].outcome is V.Outcome.UNDECIDED
    assert done.results["V-1"].outcome is V.Outcome.UNDECIDED


@pytest.mark.parametrize(("function_id", "searched", "outcome"), [
    ("unrelated", passes, "refuted"), ("parse", fails, "confirmed")])
def test_a_wrong_model_leaves_a_claim_alone_that_does_not_rest_on_it(
        tmp_path: Path, function_id: str, searched: Callable[[FrozenProposition], SearchResult], outcome: str) -> None:
    done = run(tmp_path, beside(target(scope=("parse", "unrelated")), function_id), searched=lambda row, statement: (
        passes(statement, **WRONG) if row.claim_id == "V-2" else searched(statement)))
    assert done.decided == {"V-1": (outcome, None), "V-2": ("undecided", "correspondence_disagrees")}


def test_a_statement_that_is_false_only_for_unset_bytes_gets_no_proof_search(tmp_path: Path) -> None:
    done = run(tmp_path, one(), searched=lambda _, statement: passes(statement, unset="bytes 8 to 15 of f are unset"))
    assert done.decided == {"V-1": ("undecided", "no_proof_or_counterexample")} and not done.writer.requests
    assert "bytes 8 to 15 of f are unset" in done.results["V-1"].explanation


def test_a_statement_that_no_changed_copy_breaks_is_not_proved(tmp_path: Path) -> None:
    done = run(tmp_path, one(), varied=lambda *_: SensitivityResult(None, ()))
    assert done.decided == {"V-1": ("undecided", "sensitivity_not_shown")} and not done.writer.requests


# -- failures stay with one claim

@pytest.mark.parametrize("tool", TOOLS)
def test_a_tool_failure_affects_one_claim(tmp_path: Path, tool: str) -> None:
    def frozen(place: Target, row: Claim) -> FrozenProposition:
        return freeze(place, row, function_id="read_u16" if row.claim_id == "V-1" else "parse")

    place = target()
    claims = finding(place, locations=(SourceLocation(PATH, 4, 4),)), finding(place, 2)
    done = run(tmp_path, Given.of(place, *claims, freezes=frozen), **broken(tool, "read_u16", "read_u16"))
    assert done.decided == {"V-1": ("undecided", "tool_failure"), "V-2": ("refuted", None)}
    assert f"the {tool} is gone" in done.results["V-1"].explanation
    assert (done.unit["terminal_status"], len(done.unit["gaps"])) == ("COMPLETED_WITH_GAPS", 1)
    assert done.steps("V-1")[-1] == (SEARCH if tool == "container" else PROVE, "failed")
    assert done.row("V-1").cost.model_calls == {"container": 0, "model": 3, "proof check": 1}[tool]


def test_every_model_call_is_in_the_telemetry_of_the_run(tmp_path: Path) -> None:
    rejected = ModelOutputError("cut off", usage={
        "input_tokens": 70, "output_tokens": 9, "cache_tokens": 0, "cache_write_tokens": 60})
    done = run(tmp_path, one(), Writer.in_turn(rejected, replace(proves(), cache_tokens=65)))
    assert done.decided == {"V-1": ("refuted", None)}
    records, _ = PipelineLog(done.context.run_root).read()
    calls = [row["details"] | {"job_id": row["job_id"]} for row in records if row["event_type"] == "MODEL_CALL_COMPLETED"]
    assert [(row["job_id"], row["attempt_id"], row["retry_count"]) for row in calls] == [
        (done.context.config.job_id, "attempt_0001", 0), (done.context.config.job_id, "attempt_0001", 1)]
    cost = done.row("V-1").cost
    # The telemetry has the tokens of answers. Those of the rejected one are only in the job's own cost.
    assert sum(row["input_tokens"] or 0 for row in calls) == cost.input_tokens - 70
    assert sum(row["output_tokens"] or 0 for row in calls) == cost.output_tokens - 9
    assert [row["cache_tokens"] for row in calls] == [None, 65]
    assert [(row.cache_tokens, row.cache_write_tokens) for row in done.row("V-1").steps[-1].tries] == [
        (0, 60), (65, None)]


@pytest.mark.parametrize("refusing", [1, 3], ids=["neon-answers", "hydrogen-answers"])
def test_a_refused_proof_is_asked_of_the_next_models(tmp_path: Path, refusing: int) -> None:
    refuses = (OPUS["model"], *ORDER)[:refusing]
    answered = ORDER[refusing - 1]
    done = run(tmp_path, one(), Models(proves, refuses), settings=SETTINGS)
    assert done.decided == {"V-1": ("refuted", None)}
    assert done.writer.asked == [*refuses, answered]
    assert all(replace(sent, model=OPUS["model"]) == done.writer.requests[0] for sent in done.writer.requests)
    (tried,) = done.row().steps[-1].tries
    assert (tried.provider, tried.model, tried.refused_by) == ("copilot-sdk", answered, refuses)
    assert tried.cost.model_calls == done.row().cost.model_calls == refusing + 1
    records, _ = PipelineLog(done.context.run_root).read()
    (event,) = [row for row in records if row["event_type"] == "MODEL_REFUSAL_FALLBACK"]
    assert event["job_id"] == done.context.config.job_id
    assert event["details"]["answered_model"] == answered and event["details"]["refused_models"] == list(refuses)


def test_a_proof_that_every_model_refuses_is_not_asked_for_again(tmp_path: Path) -> None:
    done = run(tmp_path, one(), Models(proves, (OPUS["model"], *ORDER)), settings=SETTINGS)
    assert done.writer.asked == [OPUS["model"], *ORDER]
    assert done.decided == {"V-1": ("undecided", "tool_failure")} and done.steps()[-1] == (PROVE, "failed")
    assert done.unit["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert f"refused by {', '.join(done.writer.asked)}" in done.results["V-1"].explanation
    (tried,) = done.row().steps[-1].tries
    assert (tried.model, tried.refused_by, tried.cost.model_calls) == (OPUS["model"], (OPUS["model"], *ORDER), 5)


def test_a_timeout_does_not_ask_another_model_for_the_proof(tmp_path: Path) -> None:
    done = run(tmp_path, one(), Models(lambda: TimeoutError("too slow")), settings=SETTINGS)
    assert done.writer.asked == [OPUS["model"]] * 3
    assert all(not row.refused_by for row in done.row().steps[-1].tries)


def test_a_try_without_a_refusal_is_stored_as_before(tmp_path: Path) -> None:
    done = run(tmp_path, one())
    (stored,) = json.loads(json.dumps(done.items.to_dict()))["claims"][0]["steps"][-1]["tries"]
    assert "refused_by" not in stored and ProofTry.from_mapping(stored, "try").refused_by == ()
    stored["cost"]["model_calls"] = 2
    with pytest.raises(ValueError, match="requires one model call"):
        ProofTry.from_mapping(stored, "try")


def test_an_earlier_failure_counts_only_with_the_same_fallback_models() -> None:
    settings = DeterminationSettings.from_mapping({"enabled": True, **SETTINGS})
    given = [settings.search_sha256("a" * 64, "b" * 64, models) for models in ((), ORDER, ORDER[::-1])]
    assert len(set(given)) == 3 and given[0] == settings.search_sha256("a" * 64, "b" * 64)


@pytest.mark.parametrize(("change", "calls"), [
    (lambda text: text, 1),
    (lambda text: text[:-9], 2),
    (lambda text: text.replace('"lemmas"', '"gave_up"', 1), 2),
], ids=["whole", "end_missing", "no_lemmas"])
def test_lemmas_put_together_from_two_parts_are_left_to_lean(
        tmp_path: Path, change: Callable[[str], str], calls: int) -> None:
    cut_off = ModelOutputError("its parts cannot be joined with certainty", failure_class="truncated_output",
                               raw_response=change(json.dumps(proves().proposal)),
                               usage={"input_tokens": 70, "output_tokens": 9})
    done = run(tmp_path, one(), Writer.in_turn(cut_off, proves()))
    assert done.decided == {"V-1": ("refuted", None)} and len(done.writer.requests) == calls
    first = done.row("V-1").steps[-1].tries[0]
    assert (first.result, first.cost.output_tokens, first.usage_reported) == (
        "accepted" if calls == 1 else "bad_answer", 9, True)


def test_tries_run_out(tmp_path: Path) -> None:
    done = run(tmp_path, one(), refuses=lambda _: "unsolved goals: n < 2", settings={"tries_per_function": 2})
    assert done.decided == {"V-1": ("undecided", "no_proof_or_counterexample")}
    assert done.steps()[-1] == (PROVE, "spent") and len(done.writer.requests) == 2
    assert "unsolved goals: n < 2" in json.dumps(done.writer.requests[1].summary)
    assert done.unit["terminal_status"] == "SUCCEEDED", "an undecided claim is an answer"


def test_what_a_proof_would_have_needed_is_reported(tmp_path: Path) -> None:
    done = run(tmp_path, one(), Writer(lambda _: gives_up("Nothing says that n is at least 2.")))
    assert done.decided == {"V-1": ("undecided", "no_proof_or_counterexample")}
    assert "Nothing says that n is at least 2." in done.results["V-1"].explanation


def test_when_the_time_is_over_no_claim_is_started(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(decide, "time", SimpleNamespace(monotonic=lambda: float("inf")))
    done = run(tmp_path, one())
    assert done.decided == {"V-1": ("undecided", "not_reached")} and not done.bench.used
    assert done.unit["terminal_status"] == "COMPLETED_WITH_GAPS"


def test_who_reported_a_claim_does_not_decide_when_it_is_its_turn(tmp_path: Path) -> None:
    place = target()
    done = run(tmp_path, Given.of(place, *(finding(place, number) for number in range(1, 7))))
    names = [f"V-{number}" for number in range(1, 7)]
    assert done.used("search") == sorted(names, key=lambda name: hashlib.sha256(name.encode()).digest()) != names
    assert [row.claim.id for row in done.items.claims] == names


# -- who sees what

def test_the_proof_writer_sees_no_hint_of_what_others_think(tmp_path: Path) -> None:
    place, secret = target(), "MARKER"
    row = replace(finding(place), title=f"{secret} title", statement=f"{secret} text", upstream_state=f"{secret}-closed",
                  source_finding_id=f"{secret}-7", cwe="CWE-787").with_gaps()
    answers = iter(("unsolved goals", None))
    done = run(tmp_path, Given.of(place, row), refuses=lambda _: next(answers))
    assert done.decided == {"V-1": ("refuted", None)} and len(done.writer.requests) == 2
    for request in done.writer.requests:
        shown = str(request)
        assert not [word for word in (secret, "CWE-787", "V-1", "See the source.", "parse reads") if word in shown]


# -- several compiled versions

def _of_both(place: Target, row: Claim) -> FrozenProposition:
    return Scene(place.contract, place.manifest, place.graph).frozen(row)


@pytest.mark.parametrize("second", [True, False], ids=["both", "one"])
def test_every_compiled_version_needs_its_own_evidence(tmp_path: Path, second: bool) -> None:
    place = CompiledTwice.of(target())
    given = Given.of(place, finding(place), freezes=_of_both)

    def vary(_: Any, statement: FrozenProposition) -> SensitivityResult:
        shown = varies(statement)
        return replace(shown, versions={"parse_b": shown.check if second else None})

    done = run(tmp_path, given, varied=vary, searched=lambda _, statement: passes(
        statement, versions={"parse_b": SearchResult(satisfiability=satisfiable(statement))}))
    if second:
        assert done.decided == {"V-1": ("refuted", None)}
        assert [row.function_id for row in done.results["V-1"].other_versions] == ["parse_b"]
    else:
        assert done.decided == {"V-1": ("undecided", "sensitivity_not_shown")}
        assert "parse_b" in done.results["V-1"].explanation


# -- the job as a whole

def test_without_a_contract_it_does_not_apply(tmp_path: Path) -> None:
    done = run(tmp_path, one(), without=[A.LEAN_COMPONENT_CONTRACT, A.LEAN_MODEL_MANIFEST, A.LEAN_FROZEN_PROPOSITION])
    assert done.unit["terminal_status"] == "NOT_APPLICABLE" and not done.bench.used


def test_without_a_claim_set_it_reports_a_gap(tmp_path: Path) -> None:
    done = run(tmp_path, one(), without=[A.LEAN_CLAIM_SET])
    assert (done.unit["terminal_status"], len(done.unit["gaps"])) == ("COMPLETED_WITH_GAPS", 1)


@pytest.mark.parametrize("artifact, old, new", [
    (A.LEAN_DETERMINATION_RESULT, '"refuted"', '"confirmed"'),
    (A.LEAN_DETERMINATION_ROUND_ITEMS, '"refuted"', '"confirmed"'),
], ids=["result", "items"])
def test_a_decision_changed_after_it_was_written_is_refused(tmp_path: Path, artifact: Any, old: str, new: str) -> None:
    done = run(tmp_path, one())
    (path,) = done.context.output_dir(artifact).glob("*.json")
    assert old in path.read_text()
    path.write_text(path.read_text().replace(old, new))
    with pytest.raises(ValueError):
        done.check_output()
