"""The job from published inputs to checked output: what is run for a claim, and what is decided."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_determination import decide
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.counterexample import Assumptions, SearchResult, SensitivityResult
from appsec_review.lean.determination.dependencies import proposition_dependencies
from appsec_review.lean.determination.proposition import FrozenProposition, used_assumptions
from tests.unit.job_lean_determination.run import (
    PROOF,
    Given,
    Writer,
    fails,
    finding,
    gives_up,
    passes,
    run,
    satisfiable,
    target,
    varies,
)
from tests.unit.lean_determination.examples import Target, freeze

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
    assert source.decode().endswith(f"{PROOF}\n")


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


def test_a_failure_on_inputs_that_may_be_impossible_confirms_nothing(tmp_path: Path) -> None:
    done = run(tmp_path, one(limits=NO), searched=lambda _, statement: fails(statement))
    assert done.decided == {"V-1": ("undecided", "input_limits_not_accepted")} and not done.writer.requests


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


def test_a_statement_that_no_changed_copy_breaks_is_not_proved(tmp_path: Path) -> None:
    done = run(tmp_path, one(), varied=lambda *_: SensitivityResult(None, ()))
    assert done.decided == {"V-1": ("undecided", "sensitivity_not_shown")} and not done.writer.requests


# -- failures stay with one claim

def test_a_tool_failure_affects_one_claim(tmp_path: Path) -> None:
    def search(row: Any, statement: FrozenProposition) -> SearchResult:
        if row.claim_id == "V-1":
            raise OSError("the container is gone")
        return passes(statement)

    done = run(tmp_path, two(target()), searched=search)
    assert done.decided == {"V-1": ("undecided", "tool_failure"), "V-2": ("refuted", None)}
    assert "the container is gone" in done.results["V-1"].explanation
    assert (done.unit["terminal_status"], len(done.unit["gaps"])) == ("COMPLETED_WITH_GAPS", 1)
    assert done.steps("V-1") == [(SEARCH, "failed")]


def test_a_model_that_cannot_be_reached_is_a_tool_failure(tmp_path: Path) -> None:
    done = run(tmp_path, one(), Writer(lambda _: RuntimeError("no such host")))
    assert done.decided == {"V-1": ("undecided", "tool_failure")}
    assert done.steps()[-1] == (PROVE, "failed")


def test_a_checker_that_breaks_is_a_tool_failure(tmp_path: Path) -> None:
    done = run(tmp_path, one(), refuses=lambda _: OSError("no space left"))
    assert done.decided == {"V-1": ("undecided", "tool_failure")}


def test_tries_run_out(tmp_path: Path) -> None:
    done = run(tmp_path, one(), refuses=lambda _: "unsolved goals: n < 2", settings={"max_proof_tries": 2})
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
    assert done.decided == {"V-1": ("undecided", "resource_limit")} and not done.bench.used
    assert done.unit["terminal_status"] == "COMPLETED_WITH_GAPS"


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

def versions(place: Target, row: Any) -> FrozenProposition:
    both, made = ("parse", "parse_again"), freeze(place, row)
    contract, manifest = place.contract, place.manifest
    return replace(
        made, other_versions=both[1:], assumption_ids=used_assumptions("parse", contract, manifest, both[1:]),
        model_functions=tuple(sorted({item.function_id for name in both for item in manifest.closure(name)})),
        depends_on=proposition_dependencies(row, "parse", contract, manifest, place.graph, both[1:]))


@pytest.mark.parametrize("second", [True, False], ids=["both", "one"])
def test_every_compiled_version_needs_its_own_evidence(tmp_path: Path, second: bool) -> None:
    place = target()
    parse = next(row for row in place.functions if row.linkage_name == "parse")
    place = replace(place, functions=(*place.functions, replace(parse, linkage_name="parse_again")),
                    scope=("parse", "parse_again", "read_u16"))
    given = Given.of(place, finding(place), freezes=versions)

    def vary(_: Any, statement: FrozenProposition) -> SensitivityResult:
        shown = varies(statement)
        return replace(shown, versions={"parse_again": shown.check if second else None})

    done = run(tmp_path, given, varied=vary, searched=lambda _, statement: passes(
        statement, versions={"parse_again": SearchResult(satisfiability=satisfiable(statement))}))
    if second:
        assert done.decided == {"V-1": ("refuted", None)}
        assert [row.function_id for row in done.results["V-1"].other_versions] == ["parse_again"]
    else:
        assert done.decided == {"V-1": ("undecided", "sensitivity_not_shown")}
        assert "parse_again" in done.results["V-1"].explanation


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
