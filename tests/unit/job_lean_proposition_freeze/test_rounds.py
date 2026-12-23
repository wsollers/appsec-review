"""What happens to a statement of an earlier round when the target changed."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from functools import cached_property
import json
from types import MappingProxyType
from typing import Any

import pytest

from appsec_review.jobs.job_lean_proposition_freeze import freeze as freezing
from appsec_review.jobs.job_lean_proposition_freeze.inputs import Component, earlier_rounds
from appsec_review.lean.determination import mapping
from appsec_review.lean.determination.claims import Claim, SourceLocation
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.model import ModelManifest
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.upkeep import follow_claims, uncovered_cases
from appsec_review.lean.determination.vocabulary import ClaimGap
from tests.unit.job_lean_claim_intake.review import PARSE, READ, SERVE, code
from tests.unit.lean_determination.examples import CLAIM_PLACE, claim, claim_set, finished, follows, refuted

from .run import Bench, Lean, Model, Modeled, Outcome, answer

ADDED = code("added", "return 0;")
CHANGED = code("parse", "n = n + 1;", "return read_u16(p, n);")


class Earlier:
    """A round in which the statements the job wrote were all proved."""

    def __init__(self, repository: Bench, place: SourceLocation = CLAIM_PLACE, *, rows: int = 1,
                 chosen: dict[str, Any] | None = None, finding: Mapping[str, Any] = MappingProxyType({}),
                 **changes: Any) -> None:
        self.repository, target = repository, repository.target(**changes)
        self.claims = [claim(target, claim_id=f"V-{number}", source_finding_id=f"V-{number}", title=f"number {number}",
                             locations=(place,), **finding)
                       for number in range(1, rows + 1)]
        self.outcome = repository.freeze(target, self.claims, Model([chosen or answer()]))
        self.bundle = finished(target, tuple(self.claims), tuple(self.outcome.frozen.values()), tuple(
            refuted(target, row, self.outcome.frozen[row.claim_id]) for row in self.claims))
        self.saved = repository.save(self.bundle)

    def followed(self, target: Modeled) -> list[Claim]:
        """The claims as the intake job restates them for a later version."""
        rows = follow_claims(self.bundle, target.graph)
        return [rows[row.claim_id].claim for row in self.claims]

    def next(self, target: Modeled, claims: Sequence[Claim] | None = None, model: Model | None = None,
             lean: Lean | None = None, **settings: Any) -> Outcome:
        return self.repository.freeze(target, self.followed(target) if claims is None else claims,
                                      model or Model([answer()]), lean, rounds=[self.saved], **settings)


class DebugBuild(Modeled):
    @cached_property
    def graph(self) -> CallGraph:
        return CallGraph(replace(super().graph.inventory, build_profile="debug"))

    @property
    def contract(self) -> ComponentContract:
        return replace(super().contract, build_profile="debug")

    @property
    def manifest(self) -> ModelManifest:
        made = super().manifest
        return replace(made, build=replace(made.build, profile="debug"))


def only(outcome: Outcome) -> RoundItem:
    assert outcome.items is not None
    (item,) = outcome.items.items
    return item


def test_a_statement_is_kept_exactly_while_what_it_was_written_from_is_unchanged(repository: Bench) -> None:
    earlier, model, lean = Earlier(repository), Model([answer()]), Lean()
    target = repository.target("// one line more\n" + READ + PARSE + SERVE)
    outcome = earlier.next(target, model=model, lean=lean)
    assert outcome.frozen == earlier.outcome.frozen and (model.asked, lean.compiled) == ([], [])
    item = only(outcome)
    assert (item.disposition, item.previous) == ("reused", item.current)
    assert (outcome.row().route, outcome.row().tries) == ("kept", ())
    # A round with the kept statement beside its new model and claims is complete and follows the earlier one.
    (row,) = earlier.followed(target)
    kept = outcome.frozen["V-1"]
    finished(target, (row,), (kept,), (follows(refuted(target, row, kept), earlier.bundle),), earlier.bundle)


def test_a_setting_may_name_the_saved_file_instead_of_its_folder(repository: Bench) -> None:
    earlier = Earlier(repository)
    earlier.saved["path"] += "/bundle.json"
    outcome = earlier.next(repository.target("// one line more\n" + READ + PARSE + SERVE))
    assert only(outcome).disposition == "reused" and outcome.frozen == earlier.outcome.frozen


@pytest.mark.parametrize(("installed", "same"), [("glibc 2.35", True), ("glibc 2.36", False)], ids=("same", "updated"))
def test_a_library_update_reopens_the_assumption_but_not_the_statement(
        repository: Bench, installed: str, same: bool) -> None:
    earlier, model = Earlier(repository, memcpy="glibc 2.35"), Model([answer()])
    target = repository.target(READ + PARSE + SERVE + ADDED, memcpy=installed)
    claims = earlier.followed(target)
    (loaded,) = earlier_rounds(None, [earlier.bundle], claim_set(target, *claims),
                               [Component(target.contract, target.manifest, target.graph, target.modules)])
    assert loaded.plan is not None
    (memcpy,) = [row for row in loaded.plan.items if row.subject == "library:memcpy"]
    assert memcpy.kept is same
    assert earlier.next(target, claims, model).frozen == earlier.outcome.frozen and model.asked == []


def test_a_statement_whose_author_was_not_asked_for_the_failures_is_written_again(
        repository: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    named = answer(error_kinds=["out_of_bounds_read"], failure_classes=["out_of_bounds"])
    finding = {"cwe": None, "hint": None, "statement": "parse reads past the end of a short packet."}
    for stored, kept in ((True, True), (False, False)):
        with monkeypatch.context() as before:
            if not stored:
                before.setattr(freezing, "freeze", lambda *given: replace(made := mapping.freeze(*given), mapping=replace(
                    made.mapping, failure_classes=())))
            earlier = Earlier(repository, chosen=named, finding=finding)
        assert bool(earlier.outcome.frozen["V-1"].mapping.failure_classes) is stored
        model = Model([named])
        outcome = earlier.next(repository.target("// one line more\n" + READ + PARSE + SERVE), model=model)
        assert outcome.frozen["V-1"].mapping.failure_classes == ("out_of_bounds",)
        item = only(outcome)
        assert (item.disposition, bool(model.asked)) == (("reused", False) if kept else ("regenerated", True))
        assert ("did not say which kinds of failure" in item.reason) is not kept


def test_a_kept_statement_is_compiled_again_when_a_module_changed(repository: Bench) -> None:
    earlier, model, lean = Earlier(repository), Model([answer()]), Lean()
    target = repository.target(READ + PARSE + SERVE + ADDED, edited="-- edited\n")
    outcome = earlier.next(target, model=model, lean=lean)
    assert outcome.frozen == earlier.outcome.frozen and model.asked == []
    assert outcome.frozen["V-1"].statement.module in lean.compiled


def test_a_kept_statement_that_no_longer_compiles_is_written_again(repository: Bench) -> None:
    earlier, model = Earlier(repository), Model([answer()])
    outcome = earlier.next(repository.target(READ + PARSE + SERVE + ADDED, edited="-- edited\n"), model=model,
                           lean=Lean(refuse=lambda name, _: "error: no" if name.startswith("Determination") else None))
    result = outcome.unfrozen["V-1"]
    assert len(model.asked) == 3 and only(outcome).disposition == "invalidated"
    assert (result.undecided_reason, result.basis) == ("property_not_expressible", "withdrawn")


def test_a_changed_function_gets_a_new_statement_from_an_author_who_is_not_told_of_the_old_one(
        repository: Bench) -> None:
    earlier, model = Earlier(repository), Model([answer()])
    outcome = earlier.next(repository.target(READ + CHANGED + SERVE), model=model)
    item, before = only(outcome), earlier.outcome.frozen["V-1"].ref
    assert (item.disposition, item.previous) == ("regenerated", before) and item.changes
    assert item.current == outcome.frozen["V-1"].ref != before
    shown = json.dumps(model.asked[0].summary)
    for word in ("refuted", before.sha256, "earlier", "previous", "round"):
        assert word not in shown, word


def test_a_claim_whose_code_is_gone_is_undecided_and_names_the_earlier_decision(repository: Bench) -> None:
    earlier, model = Earlier(repository), Model([answer()])
    target = repository.target(READ + SERVE.replace("parse(p, n)", "read_u16(p, n)"), scope=("read_u16",))
    outcome = earlier.next(target, model=model)
    result = outcome.unfrozen["V-1"]
    assert (result.undecided_reason, result.basis, model.asked) == ("code_not_traceable", "withdrawn", [])
    assert result.previous is not None and result.previous.outcome == "refuted"
    assert (only(outcome).disposition, only(outcome).current) == ("untraceable", None)


def test_a_finding_about_other_text_is_not_attached_to_the_code_at_its_line_in_a_later_round(repository: Bench) -> None:
    target, model = repository.target(), Model([answer()])
    other = claim(target, claim_id="V-1").with_gaps(ClaimGap.LOCATION_NOT_IN_SNAPSHOT)
    first = repository.freeze(target, [other], model)
    bundle = finished(target, (other,), (), (first.unfrozen["V-1"],))
    followed = follow_claims(bundle, target.graph)["V-1"].claim
    second = repository.freeze(target, [followed], model, rounds=[repository.save(bundle)])
    assert [row.unfrozen["V-1"].undecided_reason for row in (first, second)] == ["snapshot_mismatch", "code_not_traceable"]
    assert "with the text the finding was reported for" in second.unfrozen["V-1"].explanation and model.asked == []


def test_a_claim_whose_build_was_not_measured_names_the_earlier_decision_only_as_earlier(repository: Bench) -> None:
    earlier, model, same = Earlier(repository), Model([answer()]), repository.target()
    other = DebugBuild("debug", same.functions, root=same.root, commit=same.commit, component="other",
                       scope=("read_u16",))
    claims = [row.followed.claim for row in uncovered_cases(earlier.bundle, [other.graph]).values()]
    outcome = earlier.next(other, claims, model)
    result = outcome.unfrozen["V-1"]
    assert (result.outcome, result.undecided_reason, result.contract) == ("undecided", "code_not_traceable", None)
    assert "no function inventory of build profile release" in result.explanation
    assert result.previous is not None and result.previous.outcome == "refuted" and model.asked == []


def test_each_earlier_statement_is_accounted_for(repository: Bench) -> None:
    earlier = Earlier(repository, rows=2)
    target = repository.target(READ + PARSE + SERVE + ADDED)
    outcome = earlier.next(target, earlier.followed(target)[:1])
    assert outcome.items is not None
    assert {row.subject: row.disposition.value for row in outcome.items.items} == {
        earlier.outcome.frozen["V-1"].proposition_id: "reused", earlier.outcome.frozen["V-2"].proposition_id: "retired"}
    outcome = earlier.next(target, modeled=False)
    assert outcome.items is not None and outcome.status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert [row.disposition for row in outcome.items.items] == ["invalidated", "invalidated"]
    assert {row.undecided_reason for row in outcome.unfrozen.values()} == {"tool_failure"}
