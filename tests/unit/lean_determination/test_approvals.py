"""Approvals come only from people, change no decision, and are asked for without showing the outcome."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination._fields import Document
from appsec_review.lean.determination.approvals import (
    LEDGER_DIRECTORY,
    ApprovalLedger,
    approval_of,
    dismissal_ready,
    harness_subjects,
    load_ledger,
    outcomes_sha256,
    result_subjects,
)
from appsec_review.lean.determination.claims import Alert, FlowStep
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.packet import _FAULTS
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult
from tests.unit.lean_determination.examples import (
    CLAIM_PLACE,
    Target,
    answered,
    claim,
    confirmed,
    freeze,
    function,
    harness,
    lead,
    packet,
    refuted,
    sha,
)

APPROVED, REJECTED = V.ApprovalDecision.APPROVED, V.ApprovalDecision.REJECTED
EMPTY = ApprovalLedger("packet")


def test_a_refutation_is_dismissed_only_after_everything_it_needs_is_approved() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    result = refuted(target, row, proposition)
    asked = packet(target, (row,), (proposition,))
    before = outcomes_sha256([result])
    assert not dismissal_ready(result, proposition, EMPTY)
    only_reading = EMPTY.add(asked.answer("finding-1", APPROVED, decided_on="2026-12-23", seconds_spent=5,
                                          knew_answer=False))
    assert [item.id for item in approval_of(result_subjects(result, proposition), only_reading).waiting] == [
        "caller-length"]
    assert not dismissal_ready(result, proposition, only_reading)
    assert dismissal_ready(result, proposition, answered(EMPTY, asked))
    assert outcomes_sha256([result]) == before
    assert not dismissal_ready(confirmed(target, row, proposition), proposition, answered(EMPTY, asked))


@pytest.mark.parametrize("field, value", [
    ("dismissal_ready", True), ("review", {"status": "approved", "reviewer": "Ada"}), ("status", "approved")])
def test_an_approval_written_by_a_job_is_refused_inside_every_pipeline_record(field: str, value: object) -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    records: tuple[tuple[type[Document], dict[str, Any], tuple[str | int, ...]], ...] = (
        (DeterminationResult, refuted(target, row, proposition).to_dict(), ()),
        (DeterminationResult, refuted(target, row, proposition).to_dict(), ("assumptions", 0)),
        (FrozenProposition, proposition.to_dict(), ("mapping",)),
        (ComponentContract, target.contract.to_dict(), ("assumptions", 0)),
    )
    for kind, record, place in records:
        raw = json.loads(json.dumps(record))
        part = raw
        for step in place:
            part = part[step]
        part[field] = value
        with pytest.raises(ValueError, match=field):
            kind.from_mapping(raw)  # type: ignore[attr-defined]


def test_a_ledger_written_by_a_job_is_not_read(tmp_path: Path) -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    ledger = answered(EMPTY, packet(target, (row,), (proposition,)))
    written = json.dumps(ledger.to_dict())
    output = tmp_path / "runs/r1/jobs/job_lean_determination/default/current/out/packet.json"
    output.parent.mkdir(parents=True)
    output.write_text(written, encoding="utf-8")
    assert load_ledger(tmp_path, "packet") == EMPTY

    tracked = tmp_path / LEDGER_DIRECTORY / "packet.json"
    tracked.parent.mkdir(parents=True)
    tracked.symlink_to(output)
    with pytest.raises(ValueError, match="plain file"):
        load_ledger(tmp_path, "packet")
    with pytest.raises(ValueError, match="cannot name"):
        load_ledger(tmp_path, "../../runs/r1/packet")
    tracked.unlink()
    tracked.write_text(written, encoding="utf-8")
    assert load_ledger(tmp_path, "packet") == ledger
    tracked.rename(tracked.with_name("other.json"))
    with pytest.raises(ValueError, match="is for packet"):
        load_ledger(tmp_path, "other")


def test_a_rejection_stands_until_the_same_person_changes_it() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    result = refuted(target, row, proposition)
    rejected = answered(EMPTY, packet(target, (row,), (proposition,), reviewer="Bob"), REJECTED)
    both = answered(rejected, packet(target, (row,), (proposition,), reviewer="Ada"))
    assert approval_of(result_subjects(result, proposition), both).status is V.ApprovalStatus.REJECTED
    assert not dismissal_ready(result, proposition, both)
    changed = answered(both, packet(target, (row,), (proposition,), reviewer=" bob "))
    assert dismissal_ready(result, proposition, changed)
    assert len(changed.entries) == 6


def test_a_second_person_settles_an_answer_from_someone_who_knew() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    subjects = result_subjects(refuted(target, row, proposition), proposition)
    first = answered(EMPTY, packet(target, (row,), (proposition,), reviewer="Ada"), knew_answer=True)
    known = approval_of(subjects, first)
    assert (known.status, known.settled) == (V.ApprovalStatus.APPROVED, False)
    again = packet(target, (row,), (proposition,), first, reviewer="Ada")
    assert (again.assumptions, again.findings, again.not_asked) == ((), (), 2)
    asked = packet(target, (row,), (proposition,), first, reviewer="Bob")
    assert len(asked.assumptions) == len(asked.findings) == 1 and "Ada" not in json.dumps(asked.to_dict())
    second = answered(first, asked)
    assert approval_of(subjects, second).settled and second.entries[:2] == first.entries
    assert packet(target, (row,), (proposition,), second, reviewer="Cy").not_asked == 2


def test_approvals_follow_content_through_a_change_and_back() -> None:
    first = Target()
    row = claim(first)
    ledger = answered(EMPTY, packet(first, (row,), (freeze(first, row),)))

    def waiting(target: Target) -> list[str]:
        here = claim(target)
        proposition = freeze(target, here)
        subjects = result_subjects(refuted(target, here, proposition), proposition)
        return [item.kind.value for item in approval_of(subjects, ledger).waiting]

    unrelated = first.changed("two", function("other", 41, "other"))
    caller = unrelated.changed("three", function("serve", 21, "serve differently", ("parse",)))
    callee = unrelated.changed("four", function("read_u16", 1, "read differently"))
    restored = callee.changed("five", first.functions[0])
    assert [waiting(target) for target in (unrelated, caller, callee, restored)] == [
        [], ["assumption"], ["reading"], []]
    old, new = first.assumption.content_sha256, caller.assumption.content_sha256
    assert ledger.reopened(V.ApprovalSubject.ASSUMPTION, old, new)
    assert not ledger.reopened(V.ApprovalSubject.ASSUMPTION, new, old)


def test_an_unpinned_assumption_cannot_be_approved() -> None:
    target = Target(describes=None)
    row = claim(target)
    asked = packet(target, (row,), (freeze(target, row),))
    assert asked.assumptions == () and asked.unpinned_assumption_ids == ("caller-length",)


def test_a_packet_shows_the_finding_and_never_what_came_of_it() -> None:
    target = Target()
    alert = Alert("CodeQL", "2.20.0", "secret-suite", ("secret-pack",), "secret-category", "cpp/overflow", "Overflow",
                  "error", (("primary", "secret-fingerprint"),), "https://example.test/secret-alert", True,
                  ((FlowStep(CLAIM_PLACE, "the length comes from here"),),))
    rows = (
        claim(target, claim_id="secret-claim", source_id="secret-source", source_finding_id="secret-finding",
              upstream_state="secret-state", upstream_refs=("secret-ref",)),
        claim(target, claim_id="secret-alert", source_kind=V.ClaimSourceKind.SARIF, title="Length is not checked",
              alert=alert),
        lead(target, claim_id="secret-lead", title="Often changed"),
    )
    propositions = tuple(freeze(target, row) for row in rows)
    asked = packet(target, rows, propositions, harnesses=(harness(rows[0], harness_id="secret-harness"),))
    shown = json.dumps(asked.to_dict())
    for hidden in ("secret", "refuted", "confirmed", "undecided", "suppressed", "a" * 40, "Frozen.V1",
                   "vulnerability_list", "sarif"):
        assert hidden not in shown, hidden
    for needed in ("parse reads one byte past a short packet.", "the length comes from here", "cpp/overflow",
                   "A length check here was changed three times.", "length = buffer.size", "length is at most 64",
                   "for every allowed input, parse and the one modeled function it calls finishes",
                   "reading outside an object", "names no specific failure"):
        assert needed in shown, needed
    assert [row.subject for row in asked.findings].count(V.ApprovalSubject.HARNESS) == 1


def test_packet_order_depends_only_on_the_nonce() -> None:
    target = Target()
    rows = tuple(claim(target, claim_id=f"V-{index}", title=f"Finding {index}") for index in range(8))
    propositions = tuple(freeze(target, row) for row in rows)

    def titles(nonce: str, *, backwards: bool = False) -> list[str]:
        step = -1 if backwards else 1
        return [row.title for row in packet(target, rows[::step], propositions[::step], nonce=nonce).findings]

    assert titles("one") == titles("one", backwards=True)
    assert sorted(titles("one")) == sorted(titles("two")) and titles("one") != titles("two")
    assert titles("one") != [row.title for row in rows]


def test_a_packet_is_refused_for_a_statement_that_does_not_belong_to_it() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    with pytest.raises(ValueError, match="was not given"):
        packet(target, (claim(target, title="Another finding"),), (proposition,))
    other = tuple(replace(item, sha256=sha("other")) if item.kind is V.DependencyKind.CONTRACT_FUNCTION else item
                  for item in proposition.depends_on)
    with pytest.raises(ValueError, match="different contract"):
        packet(target, (row,), (replace(proposition, depends_on=other),))
    with pytest.raises(ValueError, match="no question"):
        packet(target, (row,), (proposition,)).answer("finding-9", APPROVED, decided_on="2026-12-23",
                                                      seconds_spent=1, knew_answer=False)


def test_a_harness_approval_holds_for_that_harness_only() -> None:
    target = Target()
    row = claim(target)
    check = harness(row)
    ledger = answered(EMPTY, packet(target, (row,), (), harnesses=(check,)))
    assert approval_of(harness_subjects(check), ledger).status is V.ApprovalStatus.APPROVED
    looser = replace(check, input_limits=("length is at most 8",))
    assert approval_of(harness_subjects(looser), ledger).status is V.ApprovalStatus.PROPOSED


def test_every_fault_has_plain_words() -> None:
    assert _FAULTS.keys() == set(V.ModelErrorKind)
