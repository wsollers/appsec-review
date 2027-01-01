"""A changed first question can't use an answer that was already paid for, so it never changes unnoticed."""
from __future__ import annotations

from dataclasses import asdict, replace
import json

import pytest

from appsec_review.config.owasp import CheckCards
from appsec_review.inference import ModelResult, recording
from appsec_review.owasp_workbench import assessment

from .test_audit_assessment import BATCH, PROFILE, ROOT, unknown_turn
from .test_call_context import world  # noqa: F401
from .test_program_callers import SOURCES, WAY, stores  # noqa: F401

STORED = ROOT / "tests" / "fixtures" / "owasp_first_turn" / "assessor.json"


def test_the_first_turn_of_the_assessor_still_uses_the_answers_paid_for(world, stores, settings, tmp_path):  # noqa: F811
    item, asked = world(SOURCES), []
    package, _ = item.package(stores=stores(*WAY))

    def infer(request, **_):
        asked.append(request)
        return ModelResult(unknown_turn(request))

    assessment.run_batch(repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[package], settings=settings,
                         worker_profile={**PROFILE, "max_input_tokens": 60_000}, reviewer_profile=None,
                         resolver=item.resolver, infer=infer)
    first, stored = asked[0], json.loads(STORED.read_text(encoding="utf-8"))
    assert first.role == "control_assessor" and not first.transcript
    now = {"request": json.loads(json.dumps(asdict(first))), "key": recording.request_key(first)[0],
           "wire_sha256": recording._wire_sha256(first)}
    assert now == stored, (
        "the first question of the assessor changed: every stored answer to it has to be paid for again. "
        f"If that is intended, put the new one into {STORED.relative_to(ROOT).as_posix()}")


def test_the_check_card_setting_changes_neither_the_requests_nor_the_stored_answers(world, settings, tmp_path):  # noqa: F811
    """An answer that was paid for without the cards is used again when a restarted attempt has them on, and back."""
    item = world(SOURCES)
    package, _ = item.package()

    def run(cards):
        asked, root = [], tmp_path / str(cards.enabled)
        root.mkdir()

        def infer(request, **_):
            asked.append(recording._wire_sha256(request))
            return ModelResult(unknown_turn(request))

        batch = assessment.run_batch(
            repository_root=ROOT, run_root=root, batch=BATCH, packages=[package],
            settings=replace(settings, check_cards=cards), worker_profile={**PROFILE, "max_input_tokens": 60_000},
            reviewer_profile=None, resolver=item.resolver, infer=infer)
        return asked, batch["worker"]["receipts"]

    assert run(CheckCards()) == run(CheckCards(enabled=True, max_places=5))


@pytest.mark.parametrize("value", [{"on": True}, {"enabled": 1}, {"max_places": -1}, {"max_places": True}, {"min_places_per_control": 0}, []], ids=str)
def test_a_check_card_setting_that_means_nothing_is_refused(value):
    with pytest.raises(ValueError, match="check_cards"):
        CheckCards.parse(value)
