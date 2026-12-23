"""What the proof writer is asked, which of its answers are checked, and which earlier proofs are tried."""
from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.jobs.job_lean_determination.proving import THEOREM, read_answer
from appsec_review.lean.determination.checker import Refusal
from tests.unit.job_lean_determination.run import (
    PROOF,
    Given,
    Ran,
    Writer,
    finding,
    gives_up,
    proves,
    run,
    target,
)

ROOT = Path(__file__).parents[3]


def one(root: Path, writer: Writer | None = None, numbers: tuple[int, ...] = (1,), **settings: object) -> Ran:
    place = target()
    return run(root, Given.of(place, *(finding(place, number) for number in numbers)), writer, **settings)


@pytest.mark.parametrize("change, problem", [
    ({"proof": f"import Lean\n{PROOF}"}, "import"),
    ({"proof": f"public meta import Lean\n{PROOF}"}, "import"),
    ({"proof": PROOF.replace(THEOREM, "another")}, THEOREM),
    ({"proof": f"-- theorem {THEOREM}\nexample : True := trivial"}, THEOREM),
    ({"proof": None}, ""),
    ({"answer": "gave_up"}, ""),
    ({"decision": "refuted"}, ""),
])
def test_an_answer_in_the_wrong_form_never_reaches_lean(change: dict[str, object], problem: str) -> None:
    raw = {"schema": "appsec-review/lean-proof-answer/1", "answer": "proof", "proof": PROOF, "missing": None,
           "rationale": "The bounds follow."}
    assert read_answer(raw, ROOT)[0].proof == PROOF
    answer, problems = read_answer({**raw, **change}, ROOT)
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
    assert "omega could not prove the goal" in shown[1][0]["message"] and PROOF.strip() in shown[1][0]["lean"]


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
    for name in ("asked.json", "answered.json", "proof.lean", "check.json"):
        assert len(done.saved(f"**/proof/tries/*/{name}")) == 2
