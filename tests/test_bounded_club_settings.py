from dataclasses import FrozenInstanceError
from pathlib import Path
import tomllib

import pytest

from appsec_review.config.inference_review import (
    JOB_ID, parse_frozen_inference_review_settings, parse_inference_review_settings, semantic_settings_sha256,
    semantic_settings_view,
)
from appsec_review.config.loader import overlay_capacity_keys, profile_override_keys
from appsec_review.review.bounded_club_settings import MAX_ANCHORS, MAX_NOMINATIONS, MAX_QUESTIONS, parse_club_register


OP = "asr:symbol:" + "1" * 64
OBS = "asr:tool_observation:" + "2" * 64
SPAN = "asr:source_span:" + "3" * 64
DOC = "asr:document_record:" + "4" * 64


def _register():
    question = {"question_id": "writer", "operation_id": OP, "predicate": "Stored receipts use UTC.",
                "binding": "build-1", "partition_key": "lead/" + OBS, "deciding_fact": "Which formatter is bound?",
                "countercase": "The selected formatter writes local time.", "supplier": "Build owner",
                "evidence_ids": [SPAN, DOC], "approved": True}
    scan = {"nomination_id": "s1", "origin": "scanner", "producer": "format-check", "basis_ids": [OBS],
            "status": "linked", "reason": "The format check nominated the writer.", "question_id": "writer"}
    return {
        "target_snapshot": "target-sha256:" + "a" * 64, "approval_id": "request-1", "approved_by": "Review owner",
        "max_questions": 0,
        "questions": [question, {**question, "question_id": "assertion", "binding": "source_only",
                                 "partition_key": "unit:receipts:main#00001", "approved": False,
                                 "predicate": "The test checks the offset."}],
        "nominations": [
            scan, {**scan, "nomination_id": "d1", "origin": "derived", "producer": "contract comparison",
                   "basis_ids": [DOC, SPAN], "reason": "Compare contract and implementation."},
            {**scan, "nomination_id": "o1", "origin": "owner", "producer": "Test owner",
             "basis_ids": [], "reason": "Verify the test assertion.", "question_id": "assertion"},
            {"nomination_id": "s2", "origin": "scanner", "producer": "format-check", "basis_ids": [OBS],
             "status": "excluded", "reason": "Suppressed by existing policy."},
            {"nomination_id": "d2", "origin": "derived", "producer": "second comparison", "basis_ids": [SPAN, DOC],
             "status": "unmapped", "reason": "No matching operation."},
        ],
    }


def test_freezes_ordered_questions_and_every_original_nomination_before_capping():
    raw = _register()
    club = parse_club_register(raw)
    assert club.max_questions == 0
    assert tuple((q.question_id, q.approved) for q in club.questions) == (("writer", True), ("assertion", False))
    assert [(n.origin, n.question_id) for n in club.nominations] == [
        ("scanner", "writer"), ("derived", "writer"), ("owner", "assertion"), ("scanner", None), ("derived", None)]
    for n, original in zip(club.nominations, raw["nominations"], strict=True):
        assert (n.nomination_id, n.producer, n.reason, n.status, n.basis_ids) == (
            original["nomination_id"], original["producer"], original["reason"], original["status"],
            tuple(original["basis_ids"]))
    raw["questions"][0]["evidence_ids"].clear()
    raw["nominations"].clear()
    assert club.questions[0].evidence_ids == (SPAN, DOC)
    assert isinstance(club.questions, tuple) and isinstance(club.nominations, tuple)
    assert len(club.nominations) == 5
    with pytest.raises(FrozenInstanceError):
        club.questions[0].approved = False


def test_owner_register_round_trips_only_when_present_and_participates_in_semantics():
    source = Path(__file__).parents[1] / "appsec-review.toml"
    with source.open("rb") as stream:
        raw = tomllib.load(stream)["jobs"][JOB_ID]["settings"]
    previous = parse_frozen_inference_review_settings(raw)
    assert previous.bounded_club is None
    assert "bounded_club" not in previous.as_document()
    assert "bounded_club" not in semantic_settings_view(previous)["settings"]
    register = _register()
    configured = parse_inference_review_settings({**raw, "bounded_club": register})
    document = configured.as_document()["bounded_club"]
    assert document == register
    frozen = parse_frozen_inference_review_settings({**raw, "bounded_club": document})
    assert frozen.bounded_club == configured.bounded_club
    assert semantic_settings_sha256(frozen) == semantic_settings_sha256(configured) != semantic_settings_sha256(previous)
    register["questions"].reverse()
    reordered = parse_inference_review_settings({**raw, "bounded_club": register})
    assert semantic_settings_sha256(reordered) != semantic_settings_sha256(configured)
    with pytest.raises(ValueError, match="bounded_club"):
        parse_inference_review_settings({**raw, "bounded_club": None})


def test_question_can_pin_a_single_canonical_claim():
    register = _register()
    claim_id = "claim-" + "f" * 64
    register["questions"][0]["claim_id"] = claim_id
    assert parse_club_register(register).questions[0].claim_id == claim_id


@pytest.mark.parametrize("validate", [overlay_capacity_keys, profile_override_keys])
def test_capacity_and_runtime_profiles_cannot_set_owner_register(validate):
    with pytest.raises(ValueError, match="bounded_club"):
        validate({"jobs": {JOB_ID: {"settings": {"bounded_club": {"max_questions": 1}}}}})


def test_equivalent_questions_cannot_diverge_in_approval_or_evidence_authority():
    raw = _register()
    question = raw["questions"][0]
    raw["questions"][1] = {**question, "question_id": "assertion", "predicate": " STORED   receipts use utc. ",
                           "partition_key": "other", "supplier": "other", "approved": False, "evidence_ids": [OBS]}
    with pytest.raises(ValueError, match="duplicate operation, predicate and binding"):
        parse_club_register(raw)
    raw["questions"][1]["preconditions"] = ["Alternate deployment binding is active."]
    assert len(parse_club_register(raw).questions) == 2
    del raw["questions"][1]["preconditions"]
    raw["questions"][1]["binding"] = "source_only"
    assert len(parse_club_register(raw).questions) == 2


@pytest.mark.parametrize(("where", "key", "value"), [
    ("register", "path", "register.toml"), ("question", "authority", True), ("nomination", "uri", "file:input"),
    ("register", "questions", ()), ("register", "questions", [None] * (MAX_QUESTIONS + 1)),
    ("register", "nominations", [None] * (MAX_NOMINATIONS + 1)),
    ("register", "max_questions", True), ("register", "max_questions", -1),
    ("register", "max_questions", MAX_QUESTIONS + 1), ("register", "target_snapshot", "../target"),
    ("question", "approved", 1), ("question", "question_id", "../q"), ("question", "binding", "file:///build"),
    ("question", "partition_key", "lead/../secrets"), ("question", "operation_id", "asr:symbol:"),
    ("question", "countercase", " "), ("question", "predicate", "line\nbreak"), ("question", "supplier", "a\u202eb"),
    ("question", "evidence_ids", []), ("question", "evidence_ids", [DOC, DOC]),
    ("question", "evidence_ids", [SPAN] * (MAX_ANCHORS + 1)), ("question", "evidence_ids", [SPAN + "/file"]),
    ("question", "claim_id", "claim-" + "A" * 64), ("question", "deciding_fact", "x" * 1025),
    ("nomination", "origin", ["owner"]), ("nomination", "status", "deferred"), ("nomination", "question_id", "absent"),
    ("nomination", "basis_ids", [SPAN]), ("nomination", "basis_ids", [OBS[:24]]),
    ("derived", "basis_ids", [DOC]), ("derived", "basis_ids", [DOC, DOC]),
    ("excluded", "question_id", None), ("excluded", "basis_ids", []),
], ids=[
    "external-register", "extra-authority", "external-nomination", "not-an-array", "too-many-questions",
    "too-many-nominations", "boolean-cap", "negative-cap", "excess-cap", "snapshot-path", "integer-approval",
    "unsafe-question-id", "binding-uri", "partition-traversal", "operation-prefix", "blank", "newline", "bidi-control",
    "empty-evidence", "duplicate-evidence", "excess-evidence", "inexact-evidence", "bad-claim-link", "excess-prose",
    "invalid-origin", "invalid-status", "unknown-question", "not-observation", "short-digest", "one-anchor",
    "same-anchor-twice", "excluded-null-link", "excluded-no-scanner-basis",
])
def test_rejects_invalid_or_unbounded_input(where, key, value):
    raw = _register()
    row = {"register": raw, "question": raw["questions"][0], "nomination": raw["nominations"][0],
           "derived": raw["nominations"][1], "excluded": raw["nominations"][3]}[where]
    row[key] = value
    with pytest.raises(ValueError, match="bounded_club"):
        parse_club_register(raw)


def test_requires_unique_ids_known_links_and_a_nomination_for_every_question():
    raw = _register()
    raw["questions"][1]["question_id"] = "writer"
    with pytest.raises(ValueError, match="duplicate question IDs"):
        parse_club_register(raw)
    raw = _register()
    raw["nominations"][1]["nomination_id"] = "s1"
    with pytest.raises(ValueError, match="duplicate nomination IDs"):
        parse_club_register(raw)
    raw = _register()
    owner = raw["nominations"][2]
    del owner["question_id"]
    with pytest.raises(ValueError, match="question_id"):
        parse_club_register(raw)
    owner["status"] = "unmapped"
    with pytest.raises(ValueError, match="without a linked nomination"):
        parse_club_register(raw)
