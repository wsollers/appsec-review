"""What the proof writer is asked, which of its answers are checked, and which earlier proofs are tried."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_review.guidance.compose import text_sha256
from appsec_review.inference.request import FixedTextRequest
from appsec_review.jobs.job_lean_determination.proving import THEOREM, reached, read_answer
from appsec_review.lean.determination.checker import Refusal
from appsec_review.lean.extract.library import support_modules
from tests.unit.job_lean_determination.run import (
    PROOF,
    Given,
    Ran,
    Writer,
    answered,
    finding,
    gives_up,
    lemma,
    proves,
    run,
    target,
)

ROOT = Path(__file__).parents[3]


def one(root: Path, writer: Writer | None = None, numbers: tuple[int, ...] = (1,), **settings: object) -> Ran:
    place = target()
    return run(root, Given.of(place, *(finding(place, number) for number in numbers)), writer, **settings)


STATEMENT, WANTED = {"theorem": THEOREM, "called": [{"module": "Model.t.read_u16"}]}, {"wanted": ["It returns."], "called": []}
LAST = lemma(THEOREM, statement=None)


@pytest.mark.parametrize("asked, change, problem", [
    (STATEMENT, {"lemmas": [lemma("a", f"import Lean\n{PROOF}")]}, "import"),
    (STATEMENT, {"definitions": "public meta import Lean"}, "import"),
    (STATEMENT, {"lemmas": [lemma("a"), lemma("a")]}, "same name"),
    (STATEMENT, {"lemmas": [lemma("a", statement=None)]}, "statement must be null"),
    (STATEMENT, {"lemmas": [lemma(THEOREM)]}, "statement must be null"),
    (STATEMENT, {"lemmas": [LAST, lemma("a")]}, "last"),
    (STATEMENT, {"lemmas": [LAST], "more": True}, "more"),
    (WANTED, {"lemmas": [LAST]}, "not asked for"),
    (STATEMENT, {"lemmas": []}, ""),
    (STATEMENT, {"answer": "gave_up"}, ""),
    (STATEMENT, {"decision": "refuted"}, ""),
    (STATEMENT, {"answer": "needs", "lemmas": [], "needs": [{"function": "Model.t.serve", "lemma": "It returns."}]},
     "Model.t.serve"),
], ids=["import", "import-in-definitions", "same-name", "no-type", "own-type", "not-last", "more", "not-asked", "empty",
        "mixed", "unknown-key", "not-called"])
def test_an_answer_in_the_wrong_form_never_reaches_lean(asked: dict[str, object], change: dict[str, object],
                                                        problem: str) -> None:
    raw = answered("lemmas", lemmas=[lemma("a")])
    assert read_answer(raw, asked, ROOT)[1] == ()
    answer, problems = read_answer({**raw, **change}, asked, ROOT)
    assert answer is None and problem in " ".join(problems) and problems


def test_an_answer_in_the_wrong_form_is_asked_again(tmp_path: Path) -> None:
    done = one(tmp_path, Writer.in_turn(proves(f"import Lean\n{PROOF}"), proves()))
    assert done.decided == {"V-1": ("refuted", None)}
    tries = done.row().steps[-1].tries
    assert [row.result.value for row in tries] == ["bad_answer", "accepted"]
    assert len(done.used("check")) == 1 and done.results["V-1"].cost.model_calls == 2


def test_the_writer_sees_its_refused_attempts(tmp_path: Path) -> None:
    refused = iter(("omega could not prove the goal", "unknown constant", None))
    done = one(tmp_path, refuses=lambda _: next(refused))
    assert done.decided == {"V-1": ("refuted", None)}
    shown = [request.summary["attempts"] for request in done.writer.requests]
    assert [len(rows) for rows in shown] == [0, 1, 2]
    assert "omega could not prove the goal" in shown[1][0]["message"] and shown[1][0]["lemmas"][0]["proof"] == PROOF


def test_a_question_does_not_repeat_its_fixed_text(tmp_path: Path) -> None:
    (request,) = one(tmp_path).writer.requests
    assert isinstance(request, FixedTextRequest)
    message = f"{request.guidance}\n{json.dumps(request.summary, ensure_ascii=False)}"
    files = {row["path"]: (ROOT / row["path"]).read_text(encoding="utf-8") for row in request.fixed_text.files}
    assert len(files) > 3 and not [path for path, text in files.items() if text.strip() in message]
    assert "appsec-review/lean-proof-answer/2" in request.guidance and len(request.guidance) < 1_000


def test_the_fixed_text_has_every_module_that_comes_with_the_model_library(tmp_path: Path) -> None:
    """Otherwise the same text would be in every question."""
    (request,) = one(tmp_path).writer.requests
    given, modules = {row["sha256"] for row in request.fixed_text.files}, support_modules()
    assert [name for name in reached(modules, ["CxxModel"]) if text_sha256(modules[name]) not in given] == []


def test_the_writer_gets_advice_only_after_a_proof_reached_a_limit(tmp_path: Path) -> None:
    refused = iter(("unknown constant", "(kernel) excessive memory consumption detected",
                    (Refusal.LIMIT_REACHED, ""), None))
    done = one(tmp_path, refuses=lambda _: next(refused))
    assert done.decided == {"V-1": ("refuted", None)}
    assert ["advice" in row for row in done.writer.requests[-1].summary["attempts"]] == [False, True, True]


def test_claims_with_the_same_statement_share_one_proof(tmp_path: Path) -> None:
    done = one(tmp_path, numbers=(1, 2, 3))
    assert set(done.decided.values()) == {("refuted", None)}
    assert len(done.writer.requests) == 1
    assert sorted(done.steps(name)[-1][0] for name in done.decided) == ["proof", "rerun", "rerun"]


def test_giving_up_ends_the_search_without_a_check(tmp_path: Path) -> None:
    done = one(tmp_path, Writer(lambda _: gives_up()))
    assert done.decided == {"V-1": ("undecided", "no_proof_or_counterexample")}
    assert len(done.writer.requests) == 1 and not done.used("check")


def test_every_try_can_be_read_afterwards(tmp_path: Path) -> None:
    refused = iter(("unsolved goals", None))
    done = one(tmp_path, refuses=lambda _: next(refused))
    for name in ("asked.json", "answered.json", "proof.lean", "proof.json"):
        assert len(done.saved(f"**/proof/tries/*/{name}")) == 2
