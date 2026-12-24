"""Records of earlier jobs that can't be used: a visible gap, and only the claims that need them stay undecided."""
from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs import artifacts as A
from appsec_review.jobs.artifacts import Artifact
from appsec_review.lean.determination import vocabulary as V
from tests.unit.job_lean_determination.run import (
    Given,
    Ran,
    Writer,
    differing,
    fails,
    finding,
    lemma,
    lemmas,
    proves,
    run,
    target,
)
from tests.unit.job_lean_determination.test_two_jobs import with_a_fact
from tests.unit.job_lean_statement_check.scene import BUFFER_SOURCE
from tests.unit.lean_determination.examples import freeze, seen, sha

REFUTED = ("refuted", None)
CUT = "{"
Files = Mapping[Artifact, Mapping[str, Any]]


def two() -> Given:
    place = target()
    return Given.of(place, finding(place), finding(place, 2, statement="Another one."))


def gaps(done: Ran) -> list[tuple[str, str]]:
    return [(row["scope_id"], row["reason"]) for row in done.unit["gaps"] if row["code"] == "input_unavailable"]


def _cut(given: Given) -> Files:
    first, second = given.files[A.LEAN_FROZEN_PROPOSITION].items()
    return {A.LEAN_FROZEN_PROPOSITION: dict([(first[0], CUT), second])}


def _missing(given: Given) -> Files:
    return {A.LEAN_FROZEN_PROPOSITION: dict([list(given.files[A.LEAN_FROZEN_PROPOSITION].items())[1]])}


def _twice(given: Given) -> Files:
    other = freeze(given.target, given.claims[0], proposition_id="proposition:other")
    return {A.LEAN_FROZEN_PROPOSITION: {**given.files[A.LEAN_FROZEN_PROPOSITION], "other.json": other.to_dict()}}


@pytest.mark.parametrize("change, said, lost", [
    (_cut, "no readable statement or result", 1), (_missing, "no readable statement or result", 0), (_twice, "2 records", 0),
], ids=["cut", "missing", "twice"])
def test_a_claim_without_a_usable_statement_does_not_stop_the_others(
        tmp_path: Path, change: Callable[[Given], Files], said: str, lost: int) -> None:
    given = two()
    done = run(tmp_path, given, files=change(given))
    assert done.decided == {"V-1": ("undecided", "tool_failure"), "V-2": REFUTED}
    assert said in done.results["V-1"].explanation and done.row("V-1").route.value == "stopped"
    assert len(gaps(done)) == lost and done.unit["terminal_status"] == "COMPLETED_WITH_GAPS"


@pytest.mark.parametrize("artifact", [A.LEAN_FUNCTION_CORRESPONDENCE, A.LEAN_CORRESPONDENCE_ROUND_ITEMS],
                         ids=["function", "component"])
def test_a_damaged_comparison_counts_as_none(tmp_path: Path, artifact: Artifact) -> None:
    given = two()
    done = run(tmp_path, given, files={artifact: dict.fromkeys(given.files[artifact], CUT)})
    assert set(done.decided.values()) == {("undecided", "correspondence_missing")} and not done.writer.requests
    scope, reason = gaps(done)[-1]
    assert (scope, artifact.name in reason, "can't be read" in reason) == ("packet", True, True)


@pytest.mark.parametrize("left, said", [(CUT, "can't be read"), (None, "were not published")], ids=["cut", "missing"])
@pytest.mark.parametrize("answers, decided", [
    ({}, ("undecided", "correspondence_missing")), ({"searched": lambda _, statement: fails(statement)}, ("confirmed", None)),
], ids=["holds", "fails"])
def test_a_lost_difference_may_be_about_any_model(
        tmp_path: Path, left: str | None, said: str, answers: dict[str, Any], decided: tuple[str, str | None]) -> None:
    given = two()
    files = differing(given, seen(given.target, claim=None))
    files[A.LEAN_COMPARISON_DISAGREEMENT] = dict.fromkeys(files[A.LEAN_COMPARISON_DISAGREEMENT], CUT) if left else {}
    done = run(tmp_path, given, files=files, **answers)
    assert set(done.decided.values()) == {decided} and not done.writer.requests
    (_, reason), = gaps(done)
    assert said in reason and "no claim of any contract can be refuted" in reason


def test_a_damaged_list_of_differences_stops_every_contract(tmp_path: Path) -> None:
    """A model of another contract differed while ``parse`` ran. Its record is gone, and so is the list that names it."""
    place = target()
    place = replace(place, beside=(replace(place, component="serving", scope=("serve",), called=("serve",)),))
    given = Given.of(place, finding(place))
    assert run(tmp_path, given).decided == {"V-1": REFUTED}
    lists = given.files[A.LEAN_CORRESPONDENCE_ROUND_ITEMS]
    done = run(tmp_path, given, name="run-2", files={A.LEAN_CORRESPONDENCE_ROUND_ITEMS: {
        name: CUT if name.startswith("serving/") else row for name, row in lists.items()}})
    assert done.decided == {"V-1": ("undecided", "correspondence_missing")}
    assert any(scope == "serving" and "no claim of any contract can be refuted" in reason for scope, reason in gaps(done))


@pytest.mark.parametrize("wrong", [7, None, ["x"], "x"])
def test_a_comparison_without_a_readable_environment_counts_as_none(tmp_path: Path, wrong: Any) -> None:
    given = two()
    items = {name: {**row, "native_environment_sha256": wrong}
             for name, row in given.files[A.LEAN_CORRESPONDENCE_ROUND_ITEMS].items()}
    done = run(tmp_path, given, files={A.LEAN_CORRESPONDENCE_ROUND_ITEMS: items})
    assert set(done.decided.values()) == {("undecided", "correspondence_missing")}
    assert "native_environment_sha256 is not a SHA-256 digest" in gaps(done)[-1][1]


@pytest.mark.parametrize("left, decided", [
    ({"answer": "no"}, {"V-1": ("undecided", "statement_not_accepted"), "V-2": REFUTED}),
    ({}, dict.fromkeys(("V-1", "V-2"), ("undecided", "statement_not_accepted"))),
], ids=["question-known", "nothing-known"])
def test_a_damaged_answer_may_have_been_a_no(tmp_path: Path, left: dict[str, str], decided: dict[str, Any]) -> None:
    """Not even a yes that an earlier round recorded for the same question counts then."""
    given = two()
    before = run(tmp_path, given)
    assert set(before.decided.values()) == {REFUTED}
    asked, = (row for row in given.checks if row.subject is V.CheckSubject.LEAN_STATEMENT and row.claim == given.claims[0].ref)
    left = left and {**left, "subject_sha256": asked.subject_sha256}
    done = run(tmp_path, given, name="run-2", previous=[before.as_round()], files={A.LEAN_STATEMENT_CHECK: {
        **given.files[A.LEAN_STATEMENT_CHECK], "check-damaged.json": left}})
    assert done.decided == decided and len(gaps(done)) == (1 if left else 2)


def test_a_configuration_that_names_no_model_job_is_reported(tmp_path: Path) -> None:
    done = run(tmp_path, two(), rounds_named=False)
    assert set(done.decided.values()) == {REFUTED}
    assert [scope for scope, _ in gaps(done)] == ["previous_rounds"]


def _cut_file(artifact: Artifact) -> Callable[[Path], None]:
    def change(folder: Path) -> None:
        for path in (folder / artifact.name).rglob("*.json"):
            path.write_text(CUT)
    return change


def _other_claims(folder: Path) -> None:
    path, = (folder / A.LEAN_FACT_ROUND_ITEMS.name).rglob("*.json")
    document = json.loads(path.read_text())
    document["claim_set"]["sha256"] = sha("other")
    path.write_text(json.dumps(document))


@pytest.mark.parametrize("between, decided, said", [
    (_cut_file(A.LEAN_FACT_ROUND_ITEMS), ("undecided", "internal_fact_not_proved"), "can't be read"),
    (_cut_file(A.LEAN_FACT_PROOF), ("undecided", "internal_fact_not_proved"), "can't be read"),
    (_other_claims, ("undecided", "internal_fact_not_proved"), "other claims or models"),
    (_cut_file(A.LEAN_FACT_LEMMAS), REFUTED, "starts without them"),
], ids=["items", "proof", "other-claims", "lemmas"])
def test_facts_that_can_not_be_used_count_as_not_proved(
        tmp_path: Path, between: Callable[[Path], None], decided: tuple[str, str | None], said: str) -> None:
    place = with_a_fact()
    writer = Writer(lambda task: proves() if task["lemmas"] else lemmas(lemma("small")))
    done = run(tmp_path, Given.of(place, finding(place)), writer, source=BUFFER_SOURCE, between=between)
    assert done.decided == {"V-1": decided}
    (_, reason), = gaps(done)
    assert said in reason
