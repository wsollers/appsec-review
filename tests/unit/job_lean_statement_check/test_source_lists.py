"""Every question says which source belongs to it and what of that is not shown."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.jobs.job_lean_statement_check.asking import ask
from appsec_review.jobs.job_lean_statement_check.answers import Answers, answer_all
from appsec_review.jobs.job_lean_statement_check.questions import questions_about
from appsec_review.jobs.job_lean_statement_check.sources import Code, for_assumption
from appsec_review.lean.determination.inventory import IncompleteUnit
from appsec_review.lean.determination.source_lists import SourceList
from appsec_review.lean.determination.statement_check import CheckTask, StatementCheck
from appsec_review.lean.determination.vocabulary import (
    CheckAnswer, CheckSubject, DependencyKind, SourceListKind,
)
from tests.unit.job_lean_statement_check.scene import (
    SOURCE, Model, buffer_target, checker, code_of, failure_reader, finding, says, target,
)
from tests.unit.job_lean_statement_check.test_missing_functions import grown, headed
from tests.unit.lean_determination.examples import freeze, harness

K, S = SourceListKind, CheckSubject
FURTHER_UP = "NOT SHOWN, BUT THEY CALL ONE OF THE CALLERS"
CALLERS = {K.CAN_CALL, K.IS_CALLED}
DIRECT = {*CALLERS, K.CALLER_WITHOUT_SOURCE, K.CALLS_CALLER}
BROKEN = (IncompleteUnit("src/other.cpp", "It does not compile."),)


def about(code: Code, scene: object, name: str) -> dict[SourceListKind, SourceList]:
    """The lists of the question about one of the contract's assumptions."""
    assumption = scene.contract.assumption(name)
    _, _, lists = for_assumption(code, assumption)
    return {row.kind: row for row in lists}


def test_every_question_says_which_lists_it_has(tmp_path: Path) -> None:
    claim, scene = finding(), target(("parse",))
    found = questions_about(code_of(scene, tmp_path / "a", SOURCE), {claim.claim_id: claim}, [freeze(scene, claim)],
                            [harness(claim)])
    kinds = {(row.subject, frozenset(item.kind for item in row.request.lists or ())) for row in found.tasks}
    assert kinds == {
        (S.LEAN_STATEMENT, frozenset({K.OTHER})),
        (S.ASSUMPTION, frozenset({*DIRECT, K.OTHER})),
        (S.ASSUMPTION_KIND, frozenset({*DIRECT, K.OTHER})),
        (S.INPUT_LIMITS, frozenset({*CALLERS, K.OTHER})),
        *((subject, frozenset({*CALLERS, K.OTHER})) for subject in (S.HARNESS, S.HARNESS_CONDITION, S.HARNESS_LIMITS))}
    assert {item.kind for row in found.tasks for item in row.request.lists or () if item.count} == {K.OTHER}
    scene = buffer_target()
    assert K.MAY_CHANGE in about(code_of(scene, tmp_path / "b"), scene, "buffer-count")


def test_a_file_that_could_not_be_compiled_may_hold_a_caller_and_a_writer(tmp_path: Path) -> None:
    scene = replace(target(("parse",)), incomplete=BROKEN)
    found = about(code_of(scene, tmp_path / "a", SOURCE), scene, "caller-length")[K.CAN_CALL]
    assert found.count == 1 and "src/other.cpp, which could not be compiled" in found.missing[0]
    scene = replace(buffer_target(), incomplete=BROKEN)
    found = about(code_of(scene, tmp_path / "b"), scene, "buffer-count")[K.MAY_CHANGE]
    assert any("src/other.cpp" in row for row in found.missing)


@pytest.mark.parametrize("kind, further_up", [
    (DependencyKind.DIRECT_CALLERS, K.CALLS_CALLER), (DependencyKind.TRANSITIVE_CALLERS, K.CAN_CALL)])
def test_who_calls_the_callers_decides_only_for_a_duty_of_every_caller(tmp_path: Path, kind: DependencyKind,
                                                                      further_up: SourceListKind) -> None:
    more = f"int outer(const uint8_t *p) {{ return serve(p, 1); }} // {'x' * 3000}\n"
    scene, code = grown(replace(target(("parse",)), describes=kind), SOURCE, more, {"outer": ("serve",)}, tmp_path, 1500)
    lists = about(code, scene, "caller-length")
    assert {kind: row.count for kind, row in lists.items() if row.count and kind is not K.OTHER} == {further_up: 1}
    assert lists[further_up].missing[0].startswith("outer (")
    _, omitted, _ = for_assumption(code, scene.contract.assumption("caller-length"))
    assert len([row for row in omitted if "outer (" in row]) == 1
    only_direct = kind is DependencyKind.DIRECT_CALLERS
    assert any(row.startswith(FURTHER_UP) for row in omitted) == only_direct
    assert K.CALLER_WITHOUT_SOURCE in lists


def test_the_list_counts_what_the_sentence_names(tmp_path: Path) -> None:
    names = [f"caller_number_{number}" for number in range(60)]
    more = "".join(f"int {name}(const uint8_t *p) {{ return parse(p, 1); }} // {'x' * 900}\n" for name in names)
    scene, code = grown(target(("parse",)), SOURCE, more, dict.fromkeys(names, ("parse",)), tmp_path, 1500)
    found = about(code, scene, "caller-length")[K.CAN_CALL]
    _, omitted, _ = for_assumption(code, scene.contract.assumption("caller-length"))
    said = headed(omitted, "NOT SHOWN, BUT THEY CAN CALL THE FUNCTION")
    named = sum(f"{name} (" in said for name in names)
    assert said.endswith(f"; and {found.count - named} more.") and found.count > len(found.missing) == 50


def caller_question(root: Path, limit: int, calls: str = "parse") -> CheckTask:
    """The question about the callers of ``parse``. ``outer`` is long and calls ``calls``."""
    more = f"int outer(const uint8_t *p) {{ return {calls}(p, 1); }} // {'x' * 3000}\n"
    scene, code = grown(target(("parse",)), SOURCE, more, {"outer": (calls,)}, root, limit)
    claim = finding()
    (task,) = (row for row in questions_about(code, {claim.claim_id: claim}, [freeze(scene, claim)]).tasks
               if row.subject is S.ASSUMPTION)
    return task


def test_the_model_reads_the_sentence_and_not_the_record(tmp_path: Path) -> None:
    task, model = caller_question(tmp_path, 1500), Model(lambda _: says())
    check = ask(checker(), task, infer=model).check
    assert check is not None and (check.answer, check.said) == (CheckAnswer.CANNOT_TELL, CheckAnswer.YES)
    assert "outer (" in headed(task.request.omitted, "NOT SHOWN, BUT THEY CAN CALL THE FUNCTION")
    (request,) = model.requests
    assert "lists" in task.request.to_dict() and "lists" not in request.summary["check"]
    assert request.summary["check"]["omitted"] == list(task.request.omitted)


@pytest.mark.parametrize(("passes_on", "answer"), [
    ("no", "yes"), ("yes", "cannot_tell"), (None, "cannot_tell")])
@pytest.mark.parametrize("limit", [1500, 60_000])
def test_the_model_also_answers_what_the_direct_callers_hand_on(tmp_path: Path, limit: int, passes_on: str | None,
                                                                answer: str) -> None:
    task, model = caller_question(tmp_path, limit, "serve"), Model(lambda _: says(passes_on=passes_on))
    check = ask(checker(), task, infer=model).check
    (request,) = model.requests
    assert "hand on something" in request.summary["check"]["caller_question"]
    assert check is not None and check.answer == answer
    assert (None if check.passes_on is None else check.passes_on.value) == passes_on


def test_a_question_is_asked_again_once_it_shows_what_was_missing(tmp_path: Path) -> None:
    small, large = (caller_question(tmp_path / str(limit), limit) for limit in (1500, 60_000))
    assert small.subject_sha256 == large.subject_sha256
    agent = checker()
    earlier = ask(agent, small, infer=Model(lambda _: says())).check
    refused = ask(agent, small, infer=Model(lambda _: says("no"))).check
    assert earlier is not None and refused is not None

    def answered(task: CheckTask, *rows: StatementCheck) -> Answers:
        return answer_all(agent, failure_reader(), (task,), rows, nonce="order", parallel=1,
                          on_reply=lambda _: None, infer=Model(lambda _: says()))

    assert [row.check for row in answered(small, earlier).kept] == [earlier]
    (again,) = answered(large, earlier).replies
    assert again.check is not None and again.check.answer is CheckAnswer.YES
    assert [row.check for row in answered(large, refused).kept] == [refused]
