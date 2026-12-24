"""Inputs on which a model and its code differed run again, and new ones are kept for later rounds."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.artifacts import LEAN_COMPARISON_DISAGREEMENT, LEAN_CORRESPONDENCE_ROUND_ITEMS
from appsec_review.jobs.job_lean_correspondence import job as correspondence_job
from appsec_review.jobs.job_lean_correspondence.correspond import ComponentRound
from appsec_review.jobs.job_lean_correspondence.job import ROUND_ITEMS_NAME, UNIT_ID, record_name
from appsec_review.jobs.job_lean_correspondence.shared import SharedComparisons
from appsec_review.lean.compare.run import AGREED, DIFFERS, OPEN, Tried
from appsec_review.lean.determination.bundle import save_bundle
from appsec_review.lean.determination.disagreements import to_run_again
from appsec_review.lean.determination.model import ModelDisagreement, Rechecked
from appsec_review.lean.determination.vocabulary import Disposition
from tests.unit.job_lean_claim_intake.review import undecided_round
from tests.unit.job_lean_correspondence.fakes import DISAGREED, HARNESS, UNIT, Fake, run, saved, update_of
from tests.unit.job_lean_correspondence.test_job import context, execute, install, published
from tests.unit.job_lean_correspondence.test_shared import BUDGET, OTHER
from tests.unit.lean_determination.examples import Target, claim, function, seen, sha

WHOLE = Target(scope=("serve",))
#: The same functions with another model of one of them.
NEXT = WHOLE.changed("two", rewritten=("parse",))
ALL, BOTH = ("parse", "read_u16", "serve"), ("parse", "read_u16")


def keys(*names: str) -> frozenset[tuple[str, str]]:
    return frozenset((UNIT, name) for name in names)


def tried(result: str, case: str = "case 3 0", why: str = "", ran: tuple[str, ...] = BOTH, **changes: Any) -> Tried:
    return replace(Tried(case, result, why, keys(*ran), keys(*ran)), **changes)


def repeated(*answers: Tried, **changes: Any) -> dict[str, Any]:
    return {"parse": {"repeated": {row.case: row for row in answers}, **changes}}


def earlier(target: Target = WHOLE, **changes: Any) -> ModelDisagreement:
    """What an earlier comparison saw with this program."""
    return seen(target, claim=None, test_sha256=HARNESS.sha256, **changes)


def dispositions(done: ComponentRound) -> Mapping[str, Disposition]:
    return {row.subject: row.disposition for row in done.items}


def test_an_input_that_agrees_with_a_new_model_is_listed_with_the_functions_that_ran() -> None:
    item = earlier()
    fake = Fake(repeated(tried(AGREED, ran=("parse", "not_in_the_manifest"), possible=keys(*BOTH))))
    done = run(NEXT, fake, earlier=[item])

    assert fake.again == [{"parse": ("case 3 0",)}]
    assert done.records["parse"].tested.rechecked == (Rechecked(item.ref.sha256, ("parse",)),)
    assert done.disagreements == {}


@pytest.mark.parametrize("answer, expected", [
    (tried(AGREED, sure=None, possible=None), {}),
    (tried(OPEN, why="the saved input does not fit the function: it has 2 parameters"),
     {"problem": "the saved input does not fit the function: it has 2 parameters"}),
], ids=["nobody-knows-what-ran", "no-answer"])
def test_an_input_without_a_full_answer_says_so(answer: Tried, expected: dict[str, str]) -> None:
    item = earlier()
    done = run(NEXT, Fake(repeated(answer)), earlier=[item])

    assert done.records["parse"].tested.rechecked == (Rechecked(item.ref.sha256, **expected),)
    assert done.disagreements == {}


def test_an_input_that_still_differs_is_a_new_difference_with_the_functions_that_can_have_run() -> None:
    item = earlier()
    answer = tried(DIFFERS, why="0 and 9", ran=("parse",), possible=keys(*BOTH))
    done = run(NEXT, Fake(repeated(answer, **DISAGREED)), earlier=[item])

    assert done.records["parse"].tested.rechecked == ()
    new, = done.disagreements.values()
    assert (new.case, new.seen, new.claim, new.traced) == (item.case, "0 and 9", None, True)
    assert [row.function_id for row in new.functions] == ["parse", "read_u16"]
    assert (new.model_sha256, new.test_sha256) == (NEXT.manifest.function("parse").model_sha256, HARNESS.sha256)
    assert new.log_sha256 == done.records["parse"].tested.transcript_sha256


def test_a_difference_of_this_comparison_is_kept_with_its_input() -> None:
    first = tried(DIFFERS, "case 9 1", "1 and 2", ran=("parse",))
    second = tried(DIFFERS, "case 9 22", "memory", ran=("parse",))
    done = run(WHOLE, Fake({"parse": {"differences": [first, second], **DISAGREED},
                            "serve": {"differences": [replace(first, possible=None)], **DISAGREED}}))

    mine, other, callers = sorted(done.disagreements.values(), key=lambda row: (row.function_id, row.case))
    assert (mine.case, mine.seen, [row.function_id for row in mine.functions]) == ("case 9 1", "1 and 2", ["parse"])
    assert (other.case, other.seen, other.function_id) == ("case 9 22", "memory", "parse")
    assert not callers.traced and {row.function_id for row in callers.functions} == set(ALL)


def test_a_record_that_does_not_know_the_input_is_not_kept() -> None:
    """The model is the one of the earlier round, but a search has found the input since, with another program."""
    first = run(WHOLE, Fake())
    item = seen(WHOLE, test_sha256=sha("the program of a search"))
    fake = Fake(repeated(tried(AGREED)))
    second = run(WHOLE.changed("two"), fake, saved(WHOLE, first), earlier=[item])

    assert fake.calls == [("parse",)] and second.kept == ("read_u16", "serve")
    assert "have to run again" in next(row.reason for row in second.items if row.subject == "parse")
    assert second.records["parse"].tested.rechecked == (Rechecked(item.ref.sha256, BOTH),)

    fake = Fake()
    third = run(WHOLE.changed("three"), fake, saved(WHOLE, second), earlier=[item])
    assert fake.calls == [] and third.records["parse"].ref == second.records["parse"].ref


def test_an_input_that_differs_every_time_does_not_run_in_every_round() -> None:
    first = run(WHOLE, Fake())
    item = seen(WHOLE, test_sha256=sha("the program of a search"))
    second = run(WHOLE, Fake(repeated(tried(DIFFERS, why="0 and 9"), **DISAGREED)), saved(WHOLE, first), earlier=[item])
    known = [item, *second.disagreements.values()]
    assert to_run_again(WHOLE.manifest.function("parse"), WHOLE.graph, known, HARNESS.sha256) == (item,)

    fake = Fake()
    third = run(WHOLE.changed("three"), fake, saved(WHOLE, second), earlier=known)
    assert fake.calls == [] and set(dispositions(third).values()) == {Disposition.REUSED}

    fake = Fake(repeated(tried(AGREED)))
    fourth = run(NEXT, fake, saved(WHOLE, second), earlier=known)
    assert fake.again == [{"parse": ("case 3 0",)}], "one run answers both"
    assert {row.disagreement for row in fourth.records["parse"].tested.rechecked} == {row.ref.sha256 for row in known}


def test_a_renamed_function_runs_the_input_of_the_old_one() -> None:
    code = tuple(replace(row, linkage_name="parse_all") if row.linkage_name == "parse" else row for row in WHOLE.functions)
    renamed = replace(Target(name="next", scope=("parse_all",)), functions=(
        *(row for row in code if row.linkage_name == "read_u16"), function("parse_all", 11, "parse", ("read_u16",))))
    fake = Fake()
    run(renamed, fake, earlier=[earlier()])
    assert fake.again == [{"parse_all": ("case 3 0",)}]


def test_only_a_comparison_that_ran_the_inputs_is_taken_over() -> None:
    first, second = replace(NEXT, scope=("parse",)), replace(NEXT, component=OTHER, scope=("parse",))
    item = earlier()

    def both(asked: list[ModelDisagreement], then: list[ModelDisagreement]) -> tuple[ComponentRound, Fake]:
        known, later = SharedComparisons(), Fake(repeated(tried(AGREED)))
        for target, fake, inputs in ((first, Fake(repeated(tried(AGREED))), asked), (second, later, then)):
            update = update_of(target, fake, shared=known, earlier=inputs)
            budget = replace(BUDGET, clock=fake.clock)
            update.compare(budget)
        return update.finish(budget), later

    done, fake = both([item], [item])
    assert fake.calls == []
    assert done.records["parse"].tested.rechecked == (Rechecked(item.ref.sha256, BOTH),)
    _, fake = both([], [item])
    assert fake.calls == [("parse",)]


# -- the whole job

def test_differences_are_published_and_a_missing_one_is_noticed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = Target()
    found = [tried(DIFFERS, why="1 and 2"), tried(DIFFERS, "case 3 00", "3 and 4")]
    install(monkeypatch, Fake({"parse": {"differences": found, **DISAGREED}}))
    job = context(tmp_path / "run", published(target, "p"), target.graph.inventory)

    result = execute(job)

    files = {ModelDisagreement.from_mapping(json.loads(file.read_bytes())): file
             for file in (job.output_dir(LEAN_COMPARISON_DISAGREEMENT) / "p").iterdir()}
    assert all(file.name == Path(record_name("p", item.disagreement_id)).name for item, file in files.items())
    assert {(item.function_id, item.case) for item in files} == {("parse", "case 3 0"), ("parse", "case 3 00")}
    items = json.loads((job.output_dir(LEAN_CORRESPONDENCE_ROUND_ITEMS) / "p" / ROUND_ITEMS_NAME).read_bytes())
    assert {row["sha256"] for row in items["disagreements"]} == {item.ref.sha256 for item in files}
    next(iter(files.values())).unlink()
    with pytest.raises(ValueError, match="not the ones this job made"):
        correspondence_job._validate_output(job, {"outputs": {UNIT_ID: result}})


def test_the_inputs_of_every_round_run_again_also_those_of_another_contract(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    before, now = Target(component=OTHER), Target(name="next", rewritten=("parse",))
    item = seen(before)
    fake = Fake(repeated(tried(AGREED)))
    install(monkeypatch, fake)
    ref = save_bundle(tmp_path / "round", replace(undecided_round(before, [claim(before)]), disagreements=(item,)))
    rounds = [{"contract_id": before.contract.contract_id, "path": str((tmp_path / "round").relative_to(
        Path(correspondence_job.__file__).parents[4])), "sha256": ref.sha256}]
    job = context(tmp_path / "run", published(now, "p"), now.graph.inventory, {"previous_rounds": rounds})

    result = execute(job)

    assert result["gaps"] == [] and fake.again == [{"parse": ("case 3 0",)}]
    assert result["components"][0]["repeated"] == 1

    (tmp_path / "round" / "bundle.json").write_text("{}")
    job = context(tmp_path / "damaged", published(now, "p"), now.graph.inventory, {"previous_rounds": rounds})
    gap, = execute(job)["gaps"]
    assert (gap["code"], gap["scope_id"]) == ("input_unavailable", before.contract.contract_id)
    assert "did not run again" in gap["reason"]
