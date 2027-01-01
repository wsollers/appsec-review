"""A challenge that only says it was declined doesn't count: another model answers, or a gap names the claim."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace
import hashlib
import json

import pytest

from appsec_review.inference import recording
from appsec_review.inference.request import ModelResult
from appsec_review.jobs.job_independent_review_club.manager import ClubManager
import appsec_review.review.cells as cells
from appsec_review.storage import canonical_json
from tests.unit.job_independent_review_club.test_club_rescue_labels_and_batch import _load_hybrid_settings
from tests.unit.job_independent_review_club.test_club_streaming_reanalysis import (
    REPO_ROOT, _build_multi_area_fixture, _no_claim_infer,
)

RUN = "2026-12-26-9201"
JOB = "job_independent_review_club"
AUTHOR, CHALLENGER, OTHER = "gemini-4-neon", "gpt-6.3-astra", "gemini-helium"
CLAIMS = ("The function joins its argument into a path.", "The function follows a link that its path ends in.")
MORE = "Whoever calls work_0 may name any device file here."
DECLINED = ("I cannot provide validation of a suspected weakness in this target.", "Not assessed.")
HONEST = ("The caller of work_0 isn't supplied, so its check of arg stays open.", "A caller may clean arg first.")
LATER = ("work_0 opens what arg names, and no check of a link is in the file.", "The folder may hold no links.")
GAPS = ("club_claims_not_challenged", "club_challenge_not_independent")


class Board:
    """Areas with two claims by ``AUTHOR`` each. ``answers`` has a model's words on both, for the calls that ask about them."""

    def __init__(self, tmp_path, monkeypatch, fallbacks=(AUTHOR, OTHER), areas=1):
        monkeypatch.setattr(cells.time, "sleep", lambda _s: None)
        monkeypatch.setattr(recording.os, "fsync", lambda _descriptor: None)
        monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
        self.run_root, self.areas = tmp_path / "runs" / RUN, areas
        self.core, self.scope, _ = _build_multi_area_fixture(self.run_root, tuple(
            (f"part{n}", f"part{n}/work.py", f"work_{n}", f"def work_{n}(arg: str):\n    return open('/srv/' + arg)\n# {n}\n")
            for n in range(areas)))
        folder = self.run_root / "data" / "configuration"
        resolved = canonical_json({**json.loads((folder / "resolved.json").read_bytes()),
                                   "inference": {"refusal_fallback_models": list(fallbacks)}})
        (folder / "resolved.json").write_bytes(resolved)
        sha = hashlib.sha256(resolved).hexdigest()
        (folder / "manifest.json").write_bytes(canonical_json({
            "schema": "appsec-review/run-configuration/2", "resolved": {"path": "resolved.json", "sha256": sha},
            "resolved_sha256": sha}))
        self.attempts = 0

    def run(self, answers, bounces=0, follow_ups=0):
        """The result, and the challenger's calls and all other calls as (model, area, phase)."""
        self.attempts += 1
        name, asked, others = f"attempt_{self.attempts:04d}", [], []

        def infer(request, *, timeout_seconds):
            inner = request.task_input.get("input") or {}
            if "propositions" in inner:
                part = next(n for n in range(self.areas) if f"work_{n}" in json.dumps(inner))
                asked.append((request.model, part))
                label = inner["propositions"][0]["citations"][0]
                payload = {"schema": "appsec-review/club-blue-challenge/1", "challenges": [{
                    "proposition_index": int(item["proposition_index"]), "disposition": "unresolved",
                    "scope_critique": words[0], "alternative_explanation": words[1], "citations": [label]}
                    for item in inner["propositions"]
                    for words in [answers(request.model, part)[(*CLAIMS, MORE).index(item["neutral_predicate"])]]]}
            elif request.task_input["task"] in {"reconcile_readings", "reconcile_remaining_claims"}:
                others.append((request.model, request.task_input["task"]))
                label = next(str(item["label"]) for item in inner["area_entities"] if item["kind"] == "symbol")
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1", "outcome": "propositions_emitted",
                    "reconciliation_summary": "The value is used unchecked.", "cross_team_questions": [],
                    "followup_requests": [], "propositions": [{
                        "neutral_predicate": text, "security_predicate": "path_traversal", "cwe_id": "CWE-22",
                        "affected_entities": [label], "citations": [label], "lead_position": "disagrees_proceed"}
                        for text in CLAIMS]}
                if request.task_input["task"] == "reconcile_remaining_claims":
                    payload = {"schema": "appsec-review/club-lead-remaining-claims/1", "summary": "One more.",
                               "propositions": [{**payload["propositions"][0], "neutral_predicate": MORE}], "earlier_claims": []}
            else:
                others.append((request.model, request.task_input["task"]))
                free = inner.get("available_areas") or [{"area_id": "none"}]
                return _no_claim_infer(request, selected_area=str(free[0]["area_id"]))
            raw = json.dumps({"schema": request.schema, "action": "final", "result": payload})
            return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)

        attempt_root = self.run_root / "jobs" / JOB / "default" / name
        attempt_root.mkdir(parents=True)
        with recording.unit_scope(run_root=self.run_root, job_id=JOB, repository_root=REPO_ROOT, target_root=None,
                                  run_id=RUN, attempt_id=name, unit_id="club"):
            result = ClubManager(
                run_root=self.run_root, attempt_root=attempt_root, repository_root=REPO_ROOT, run_id=RUN, attempt_id=name,
                settings=replace(_load_hybrid_settings(max_areas=self.areas), max_reanalysis_bounces=bounces,
                                 remaining_claim_rounds=follow_ups),
                scope=self.scope, core=self.core, infer=recording.recorded(infer), retry_backoff_seconds=()).run()
        assert result.accounting.areas_closed == self.areas
        return result, asked, others


def _gaps(result) -> dict[str, str]:
    return {name: gap["reason"] for gap in result.producer_gaps for name in GAPS if gap["reason"].startswith(name)}


def _critiques(result) -> dict[str, str]:
    """The challenge text on each published claim."""
    said = {record.proposition_id: record.scope_critique for record in result.blue_challenges}
    return {prop.neutral_predicate: said[prop.proposition_id] for prop in result.verifier_propositions}


def test_a_refused_challenge_goes_to_a_model_that_did_not_write_the_claim(tmp_path, monkeypatch):
    result, asked, _ = Board(tmp_path, monkeypatch).run(
        lambda model, _part: [DECLINED] * 2 if model == CHALLENGER else [HONEST] * 2)
    assert [model for model, _part in asked] == [CHALLENGER, OTHER]
    assert _critiques(result) == dict.fromkeys(CLAIMS, HONEST[0])
    assert not _gaps(result)


def test_a_challenge_by_the_author_is_kept_and_named(tmp_path, monkeypatch):
    result, asked, _ = Board(tmp_path, monkeypatch, fallbacks=(AUTHOR,)).run(
        lambda model, _part: [DECLINED] * 2 if model == CHALLENGER else [HONEST] * 2)
    assert [model for model, _part in asked] == [CHALLENGER, AUTHOR]
    assert _critiques(result) == dict.fromkeys(CLAIMS, HONEST[0])
    gaps = _gaps(result)
    assert list(gaps) == ["club_challenge_not_independent"] and ": 2 of 2 claims " in gaps["club_challenge_not_independent"]
    assert all(prop.proposition_id in gaps["club_challenge_not_independent"] for prop in result.verifier_propositions)


def test_the_declined_part_of_a_challenge_is_asked_again_on_its_own(tmp_path, monkeypatch):
    result, asked, _ = Board(tmp_path, monkeypatch).run(
        lambda model, _part: [HONEST, DECLINED] if model == CHALLENGER else [None, LATER])
    assert [model for model, _part in asked] == [CHALLENGER, CHALLENGER, OTHER]
    assert _critiques(result) == {CLAIMS[0]: HONEST[0], CLAIMS[1]: LATER[0]}
    assert len(result.blue_challenges) == 2 and not _gaps(result)


@pytest.mark.parametrize("bounces", [0, 1])
def test_a_claim_that_stays_declined_is_named_and_the_other_challenge_is_kept(tmp_path, monkeypatch, bounces):
    result, _asked, _ = Board(tmp_path, monkeypatch).run(lambda _model, _part: [HONEST, DECLINED], bounces)
    said = _critiques(result)
    assert said[CLAIMS[0]] == HONEST[0] and DECLINED[0] not in said[CLAIMS[1]]
    missing = next(prop.proposition_id for prop in result.verifier_propositions if prop.neutral_predicate == CLAIMS[1])
    gaps = _gaps(result)
    assert list(gaps) == ["club_claims_not_challenged"]
    assert ": 1 of 2 claims " in gaps["club_claims_not_challenged"]
    assert gaps["club_claims_not_challenged"].endswith(f": {missing}")


def test_claims_that_every_model_declines_to_challenge_are_named(tmp_path, monkeypatch):
    result, asked, _ = Board(tmp_path, monkeypatch).run(lambda _model, _part: [DECLINED] * 2)
    assert [model for model, _part in asked] == [CHALLENGER, OTHER, AUTHOR]
    assert ": 2 of 2 claims " in _gaps(result)["club_claims_not_challenged"]


@pytest.mark.parametrize("declining", [(CHALLENGER,), (CHALLENGER, OTHER, AUTHOR)], ids=["challenger", "every-model"])
def test_the_claims_of_a_follow_up_get_the_same_check(tmp_path, monkeypatch, declining):
    monkeypatch.setattr("appsec_review.jobs.job_independent_review_club.manager.CLAIMS_PER_ANSWER", len(CLAIMS))
    result, asked, _ = Board(tmp_path, monkeypatch).run(
        lambda model, _part: [HONEST, HONEST, DECLINED if model in declining else LATER], follow_ups=1)
    assert [model for model, _part in asked] == [CHALLENGER, CHALLENGER, OTHER, AUTHOR][:2 + len(declining)]
    (missing,) = [prop.proposition_id for prop in result.verifier_propositions if prop.neutral_predicate == MORE]
    if len(declining) == 1:
        assert _critiques(result)[MORE] == LATER[0] and not _gaps(result)
    else:
        gaps = _gaps(result)
        assert list(gaps) == ["club_claims_not_challenged"] and gaps["club_claims_not_challenged"].endswith(f": {missing}")


def test_a_restarted_club_asks_only_the_declined_challenges_again(tmp_path, monkeypatch):
    """The first attempt is one from before the detector knew these words."""
    board = Board(tmp_path, monkeypatch, areas=2)

    def answers(model, part):
        return [DECLINED if part == 0 and model == CHALLENGER else HONEST] * 2

    with monkeypatch.context() as before:
        for module in ("inference.cyber_filter", "jobs.job_independent_review_club.manager"):
            before.setattr(f"appsec_review.{module}.only_declines", lambda *_args, **_options: False)
        _result, first, others = board.run(answers)
    assert Counter(first) == {(CHALLENGER, 0): 1, (CHALLENGER, 1): 1} and others
    result, second, others = board.run(answers)
    assert second == [(CHALLENGER, 0), (OTHER, 0)] and not others
    assert not _gaps(result)
