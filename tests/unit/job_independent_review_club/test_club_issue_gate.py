"""The club's propositions pass the issue gate before the embedded Blue challenge, and none of them gets lost."""
from __future__ import annotations

from copy import deepcopy
from collections.abc import Callable
import hashlib
import json
from pathlib import Path
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.independent_club import parse_independent_club_settings
from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.config.vetting import SEVERITY_LEVELS, VettingSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelTimeout, ProviderError
from appsec_review.jobs.job_independent_review_club import job as club_job
from appsec_review.jobs.job_independent_review_club.manager import ClubManager
from appsec_review.jobs.job_independent_review_club.publication import serialize_club_run_result
from appsec_review.review import cells
from appsec_review.review.issue_stream import Rating, Reachability, decide
from appsec_review.review.lead_first_check import ReachabilityMissingError, UnusableAnswersError
from appsec_review.review.models import IntegrityError
from appsec_review.review.pre_vetting import scored_with
from appsec_review.storage import canonical_json
from tests.config_support import toml_document
from tests.unit.job_independent_review_club.test_club_streaming_reanalysis import (
    REPO_ROOT, _base_settings, _build_multi_area_fixture,
)

SCORE = "appsec-review/pre-vetting-score-result/1"
FLAWED = 'def exec_sql(conn, raw):\n    return conn.execute("SELECT * FROM t WHERE k=\'" + raw)\n# end\n'
SEVERE = ("exec_sql builds its query from raw.", "sql_injection", "CWE-89")
MINOR = ("exec_sql opens the path that raw names.", "path_traversal", "CWE-22")
OPEN = ("exec_sql hands raw to a shell.", "command_injection", "CWE-78")
COPY = ("raw can end the query of exec_sql.", *SEVERE[1:], "names only the function")    # a second claim about SEVERE
TWIN = ("exec_sql names the table t in its query.", *SEVERE[1:])                         # another one, with the same claim id
RATINGS = {"severe": Rating(floor="high", ceiling="high"), "minor": Rating(floor="low", ceiling="low"),
           "refused": Rating(cause="refused"), "budget": Rating(cause="budget"), "stopped": Rating(cause="stopped")}
HELD = {"no_route_found": Reachability("no_route_found"),
        "missing_fact": Reachability("missing_fact", reasons=("open_call",))}


class Club:
    """Plays every role of the club. The Lead makes ``claims``, and ``again`` after the challenge.

    Blue contradicts every claim, or only ``contradicted`` ones. An answer without claims has the outcome ``empty``.
    With several answers after challenges, ``later`` has those after the first one.
    """

    def __init__(self, claims: list[tuple[str, ...]], again: list[tuple[str, ...]] | None = None,
                 contradicted: list[tuple[str, ...]] | None = None, *, empty: str = "no_claim",
                 later: list[list[tuple[str, ...]]] | None = None) -> None:
        self.claims, self.again, self.empty, self.later = claims, again, empty, later or []
        self.contradicted = None if contradicted is None else {text for text, *_ in contradicted}
        self.calls: list[str] = []
        self.challenged: list[list[str]] = []
        self.rated: list[str] = []
        self._lock = threading.Lock()

    def __call__(self, request: Any, *, timeout_seconds: int) -> ModelResult:
        task = request.task_input
        if request.schema == SCORE:
            return self._rate(task)
        given = dict(task.get("input") or {})
        labels = {row.get("kind"): row["label"] for row in reversed(given.get("area_entities") or [])}
        cited = [labels.get("symbol", "A1"), labels.get("sink_site", labels.get("symbol", "A1"))]
        with self._lock:
            self.calls.append(request.role)
        if request.role == "club_team_lead" and task["task"] == "select_and_frame_area":
            result = {"schema": "appsec-review/club-lead-selection/1", "area_id": given["available_areas"][0]["area_id"],
                      "selection_reason": "It is open.", "outside_in_question": "Contract?",
                      "inside_out_question": "Guards?", "shared_boundaries_noted": []}
        elif request.role == "club_team_lead":
            claims = self.claims
            if self.again is not None and "prior_propositions" in given:
                claims = self.again
                self.again = self.later.pop(0) if self.later else self.again
            result = {"schema": "appsec-review/club-lead-reconciliation/1",
                      "outcome": "propositions_emitted" if claims else self.empty, "reconciliation_summary": "Read twice.",
                      "propositions": [{"neutral_predicate": text, "security_predicate": predicate, "cwe_id": cwe,
                                        "affected_entities": cited[:1] if one_place else cited, "citations": cited,
                                        "lead_position": "disagrees_proceed"}
                                       for text, predicate, cwe, *one_place in claims],
                      "cross_team_questions": [], "followup_requests": []}
        elif request.role == "club_blue_challenger":
            texts = [row["neutral_predicate"] for row in given["propositions"]]
            with self._lock:
                self.challenged.append(texts)
            result = {"schema": "appsec-review/club-blue-challenge/1", "challenges": [
                {"proposition_index": row["proposition_index"], "scope_critique": "A caller checks raw.",
                 "disposition": "contradicts" if self.contradicted is None or row["neutral_predicate"] in self.contradicted
                 else "unresolved", "alternative_explanation": "It is bound.", "citations": cited[:1]}
                for row in given["propositions"]]}
        else:
            result = {"schema": "appsec-review/club-reviewer-observation/1",
                      "direction": "outside_in" if request.role == "club_outside_in_reviewer" else "inside_out",
                      "prediction": "Safe.", "observation_summary": "Read it.", "citations": cited,
                      "strongest_counterevidence": "None.", "counterevidence_citations": [],
                      "uncertainty_and_limits": "None.", "missing_fact": None, "missing_supplier": None}
        answer = {"schema": request.schema, "action": "final", "result": result}
        return ModelResult(proposal=answer, input_tokens=40, output_tokens=20, raw_response=json.dumps(answer))

    def _rate(self, task: Any) -> ModelResult:
        """High for the query, low for everything else."""
        with self._lock:
            self.calls.append("rating")
            self.rated += [row["statement"] for row in task["issues"]]
        return ModelResult({"schema": SCORE, "items": [{
            "issue_id": row["issue_id"], "severity": "high" if row["statement"] == SEVERE[0] else "low", "ceiling": None,
            "depends_on": None, "reason": "As the source shows.", "lines": [f"{label}:2" for label in row["sources"][:1]],
        } for row in task["issues"]]}, input_tokens=100, output_tokens=10)


class Gate:
    """Rates each proposition as ``says`` has it by its text, and keeps what it was asked about."""

    def __init__(self, says: dict[str, str]) -> None:
        self.says, self.asked = says, []

    def __call__(self, propositions: Any, stop: Callable[[], bool]) -> tuple[Any, ...]:
        self.asked.append([prop.neutral_predicate for prop in propositions])
        return tuple(decide(
            issue_id=prop.claim_id, lane="club", package_id=prop.area_id, weaknesses=(prop.cwe_id,),
            statement=prop.neutral_predicate, locations=(), rating=RATINGS.get(says, RATINGS["severe"]),
            reachability=HELD.get(says), vetting=VettingSettings())
            for prop in propositions for says in (self.says[prop.neutral_predicate],))


@pytest.fixture
def area(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """One area with one function, in a file of the given name."""
    monkeypatch.setattr(cells.time, "sleep", lambda _seconds: None)

    def build(path: str = "alpha/query.py") -> SimpleNamespace:
        run_root = tmp_path / "runs" / "2026-12-15-9120"
        attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
        attempt_root.mkdir(parents=True)
        core, scope, _ids = _build_multi_area_fixture(run_root, (("alpha", path, "exec_sql", FLAWED),))
        return SimpleNamespace(run_root=run_root, attempt_root=attempt_root, core=core, scope=scope)

    return build


def _run(area: SimpleNamespace, club: Club, gate: Gate | None, *, bounces: int = 0) -> Any:
    return ClubManager(
        run_root=area.run_root, attempt_root=area.attempt_root, repository_root=REPO_ROOT, run_id=area.run_root.name,
        attempt_id="attempt_0001", settings=_base_settings(teams=1, max_reanalysis_bounces=bounces), scope=area.scope,
        core=area.core, infer=club, retry_backoff_seconds=(), issue_gate=gate).run()


def _outcomes(result: Any) -> dict[str, str]:
    """What was published, by text."""
    assert len({prop.neutral_predicate for prop in result.verifier_propositions}) == len(result.verifier_propositions)
    return {prop.neutral_predicate: result.issue_decisions[prop.proposition_id]["outcome"]
            for prop in result.verifier_propositions}


def _blue(result: Any) -> dict[str, tuple[str | None, bool]]:
    """What Blue said about each published proposition, by text."""
    return {prop.neutral_predicate: (prop.blue_disposition, prop.disputed_by_embedded_blue)
            for prop in result.verifier_propositions}


def _without_claim(result: Any) -> list[str]:
    return [gap["reason"] for gap in result.producer_gaps if gap["reason"].startswith("club_blue_challenge_without_claim")]


def _withdrawn(result: Any) -> dict[str, tuple[str | None, str | None, str]]:
    """By text, Blue's word about what the only area no longer claims, and the Lead's reason. The count must agree."""
    document, = result.reconciliations
    rows = document.get("withdrawn_propositions", [])
    assert result.accounting.to_dict()["propositions_withdrawn"] == len(rows)
    return {row["neutral_predicate"]: (row["blue_disposition"], row["blue_critique"], row["reason"]) for row in rows}


def _settled(result: Any) -> list[str]:
    return [event.detail for event in result.stage_transitions if event.stage == "claim_settled"]


def test_only_what_the_gate_lets_through_is_challenged_and_all_of_it_is_published(area) -> None:
    club = Club([MINOR, SEVERE, OPEN], again=[SEVERE])
    gate = Gate({SEVERE[0]: "severe", MINOR[0]: "minor", OPEN[0]: "refused"})
    result = _run(area(), club, gate)

    assert club.challenged == [[SEVERE[0]]]
    assert _outcomes(result) == {SEVERE[0]: "passed", MINOR[0]: "below_severity", OPEN[0]: "not_scored"}
    assert {prop.neutral_predicate for prop in result.verifier_propositions if prop.disputed_by_embedded_blue} == {SEVERE[0]}
    assert dict(result.accounting.propositions_set_aside) == {"below_severity": 1, "not_scored": 1}
    assert (result.accounting.propositions_emitted, result.accounting.verifier_handoffs_emitted) == (3, 3)
    document, = result.reconciliations
    assert {row["neutral_predicate"] for row in document["propositions"]} == {SEVERE[0], MINOR[0], OPEN[0]}
    assert serialize_club_run_result(result)["issue_decisions"] == result.issue_decisions


def test_without_a_gate_every_proposition_is_challenged(area) -> None:
    club = Club([MINOR, SEVERE])
    result = _run(area(), club, None)

    assert sorted(text for texts in club.challenged for text in texts) == sorted([MINOR[0], SEVERE[0]])
    assert result.issue_decisions is None and "issue_decisions" not in serialize_club_run_result(result)
    assert dict(result.accounting.propositions_set_aside) == {}


def test_an_area_whose_propositions_are_all_set_aside_is_settled_without_a_challenge(area) -> None:
    club = Club([MINOR, OPEN])
    result = _run(area(), club, Gate({MINOR[0]: "minor", OPEN[0]: "refused"}), bounces=1)

    assert club.challenged == [] and _settled(result) == ["all_set_aside_by_issue_gate"]
    assert _outcomes(result) == {MINOR[0]: "below_severity", OPEN[0]: "not_scored"}
    assert [row["outcome"] for row in result.reconciliations] == ["propositions_emitted"]
    assert result.accounting.areas_closed == 1
    assert result.accounting.zero_proposition_blue_skips == 0                        # the Lead did make propositions


def test_a_withdrawal_takes_back_only_what_was_challenged(area) -> None:
    club, gate = Club([SEVERE, MINOR], again=[]), Gate({SEVERE[0]: "severe", MINOR[0]: "minor"})
    result = _run(area(), club, gate, bounces=1)

    assert club.challenged == [[SEVERE[0]]] and len(gate.asked) == 1
    assert _outcomes(result) == {MINOR[0]: "below_severity"}
    kept, = result.verifier_propositions
    assert (kept.disputed_by_embedded_blue, kept.blue_disposition) == (False, None)  # Blue spoke about the other one
    assert _without_claim(result) == []                                              # the Lead said that it withdraws all


@pytest.mark.parametrize("bounces", [0, 1, 2])
def test_an_area_whose_lead_withdraws_every_claim_keeps_them_readable(area, bounces) -> None:
    result = _run(area(), Club([SEVERE, OPEN], again=[], contradicted=[SEVERE]), None, bounces=bounces)

    document, = result.reconciliations
    assert (document["outcome"], list(document["propositions"]), list(result.verifier_propositions)) == ("no_claim", [], [])
    said = ("A caller checks raw.", "Read twice.")
    assert _withdrawn(result) == {SEVERE[0]: ("contradicts", *said), OPEN[0]: ("unresolved", *said)}
    assert {(row["cwe_id"], row["answer_outcome"]) for row in document["withdrawn_propositions"]} == {
        (SEVERE[2], "no_claim"), (OPEN[2], "no_claim")}
    assert result.accounting.propositions_emitted == 0 and _without_claim(result) == []
    published = serialize_club_run_result(result)["reconciliations"][0]["withdrawn_propositions"]
    assert {row["proposition_id"] for row in published} == {record.proposition_id for record in result.blue_challenges}


@pytest.mark.parametrize(("claims", "again", "gone"), [
    ([SEVERE, OPEN], [OPEN], SEVERE),
    ([SEVERE, OPEN], [MINOR, OPEN], SEVERE),
    ([SEVERE, OPEN], [OPEN, TWIN], SEVERE),
    ([SEVERE, TWIN], [TWIN], SEVERE),
], ids=["dropped", "replaced_by_another_weakness", "replaced_by_another_statement", "one_of_two_with_one_claim_id"])
@pytest.mark.parametrize("bounces", [0, 1, 2])
def test_a_claim_that_the_lead_drops_from_its_answer_is_listed_as_withdrawn(area, claims, again, gone, bounces) -> None:
    result = _run(area(), Club(claims, again=again, contradicted=[SEVERE]), None, bounces=bounces)

    assert _withdrawn(result) == {gone[0]: ("contradicts", "A caller checks raw.", "Read twice.")}
    assert {prop.neutral_predicate for prop in result.verifier_propositions} == {text for text, *_ in again}


@pytest.mark.parametrize("bounces", [0, 1, 2])
def test_only_what_was_challenged_is_listed_as_withdrawn(area, bounces) -> None:
    gate = Gate({SEVERE[0]: "severe", MINOR[0]: "minor"})
    result = _run(area(), Club([SEVERE, MINOR], again=[]), gate, bounces=bounces)

    assert set(_withdrawn(result)) == {SEVERE[0]} and set(_outcomes(result)) == {MINOR[0]}


def test_a_claim_that_the_lead_makes_again_is_not_withdrawn(area) -> None:
    club = Club([SEVERE, OPEN], again=[OPEN], later=[[OPEN, SEVERE]])
    result = _run(area(), club, None, bounces=2)

    assert [sorted(texts) for texts in club.challenged] == [sorted([SEVERE[0], OPEN[0]]), [OPEN[0]]]
    assert {prop.neutral_predicate for prop in result.verifier_propositions} == {SEVERE[0], OPEN[0]}
    assert _withdrawn(result) == {}


@pytest.mark.parametrize("bounces", [0, 1, 2])
def test_an_answer_that_lacks_evidence_is_a_gap_with_and_without_a_bounce(area, bounces) -> None:
    result = _run(area(), Club([SEVERE], again=[], empty="unresolved_missing_evidence"), None, bounces=bounces)

    named = [gap["reason"] for gap in result.producer_gaps if "reported unresolved_missing_evidence" in gap["reason"]]
    assert len(named) == 1 and named[0].endswith("Read twice.")
    assert result.reconciliations[0]["withdrawn_propositions"][0]["answer_outcome"] == "unresolved_missing_evidence"


@pytest.mark.parametrize("bounces", [0, 1, 2])
def test_a_challenge_stays_with_its_claim_when_the_lead_changes_the_order(area, bounces) -> None:
    result = _run(area(), Club([SEVERE, OPEN], again=[OPEN, SEVERE], contradicted=[SEVERE]), None, bounces=bounces)

    said = {SEVERE[0]: ("contradicts", True), OPEN[0]: ("unresolved", False)}
    assert _blue(result) == said and _without_claim(result) == []
    text = {prop.proposition_id: prop.neutral_predicate for prop in result.verifier_propositions}
    assert {(text[record.proposition_id], record.disposition) for record in result.blue_challenges} == {
        (statement, disposition) for statement, (disposition, _) in said.items()}
    assert result.accounting.propositions_disputed_by_blue == 1


@pytest.mark.parametrize("bounces", [0, 1, 2])
@pytest.mark.parametrize("kept", [OPEN, COPY], ids=["another_claim", "same_identity"])
def test_a_challenge_of_a_dropped_claim_marks_no_other_claim(area, kept, bounces) -> None:
    result = _run(area(), Club([SEVERE, kept], again=[kept], contradicted=[SEVERE]), None, bounces=bounces)

    assert _blue(result) == {kept[0]: ("unresolved", False)}
    gap, = _without_claim(result)
    assert gap.startswith("club_blue_challenge_without_claim: 1 of 2 ")


@pytest.mark.parametrize("bounces", [0, 1, 2])
def test_another_statement_about_the_same_place_is_a_new_claim(area, bounces) -> None:
    result = _run(area(), Club([SEVERE, OPEN], again=[OPEN, TWIN], contradicted=[SEVERE]), None, bounces=bounces)

    assert _withdrawn(result) == {SEVERE[0]: ("contradicts", "A caller checks raw.", "Read twice.")}
    assert _blue(result) == {TWIN[0]: (None, False), OPEN[0]: ("unresolved", False)}
    gap, = _without_claim(result)
    assert gap.startswith("club_blue_challenge_without_claim: 1 of 2 ")


def test_a_claim_that_is_new_after_the_challenge_passes_the_gate_too(area) -> None:
    club = Club([SEVERE, MINOR], again=[SEVERE, OPEN])
    gate = Gate({SEVERE[0]: "severe", MINOR[0]: "minor", OPEN[0]: "minor"})
    result = _run(area(), club, gate, bounces=1)

    assert [sorted(texts) for texts in gate.asked] == [sorted([SEVERE[0], MINOR[0]]), sorted([SEVERE[0], OPEN[0], MINOR[0]])]
    assert all(texts == [SEVERE[0]] for texts in club.challenged)
    assert _outcomes(result) == {SEVERE[0]: "passed", MINOR[0]: "below_severity", OPEN[0]: "below_severity"}


@pytest.mark.parametrize(("cause", "named"), [
    ("budget", "club_claim_scoring_unfinished: 0 failed and 1 waiting of 2: the review's call budget is used up (1)"),
    ("stopped", "club_claim_scoring_unfinished: 0 failed and 1 waiting of 2: "),
    ("refused", None),                                                               # it was asked about
])
def test_a_proposition_that_nobody_was_asked_about_is_a_gap(area, cause, named) -> None:
    result = _run(area(), Club([SEVERE, MINOR]), Gate({SEVERE[0]: "severe", MINOR[0]: cause}))

    gaps = [gap for gap in result.producer_gaps if gap["scope_id"] == "club_claim_scoring"]
    assert [(gap["code"], gap["reason"].startswith(named)) for gap in gaps] == ([("truncated", True)] if named else [])
    assert _outcomes(result)[MINOR[0]] == "not_scored"


def _linked(result: Any) -> dict[str, list[str]]:
    """Which other statements each published one names as about the same place, by text."""
    text = {prop.proposition_id: prop.neutral_predicate for prop in result.verifier_propositions}
    return {prop.neutral_predicate: [text[other] for other in prop.same_place_as] for prop in result.verifier_propositions}


@pytest.mark.parametrize(("low_one", "waiting"), [(SEVERE, COPY), (COPY, SEVERE), (TWIN, SEVERE)],
                         ids=["both_places", "one_place", "one_claim_id"])
@pytest.mark.parametrize("cause", ["budget", "refused", "no_route_found", "missing_fact"])
def test_a_low_rated_statement_never_hides_another_one_that_waits(area, cause, low_one, waiting) -> None:
    target, gate = area(), Gate({low_one[0]: "minor", waiting[0]: cause})
    outcome = cause if cause in HELD else "not_scored"
    for number, rows in enumerate(([low_one, waiting], [waiting, low_one])):
        target.attempt_root = target.attempt_root.with_name(f"attempt_{number + 1:04d}")
        result = _run(target, Club(rows), gate)

        assert _outcomes(result) == {low_one[0]: "below_severity", waiting[0]: outcome}
        assert _linked(result) == {low_one[0]: [waiting[0]], waiting[0]: [low_one[0]]}
        assert (result.accounting.verifier_handoffs_emitted, result.accounting.verifier_handoff_places) == (2, 1)
        assert dict(result.accounting.propositions_set_aside) == {"below_severity": 1, outcome: 1}
        gaps = [gap for gap in result.producer_gaps if gap["scope_id"] == "club_claim_scoring"]
        assert len(gaps) == (cause == "budget")


def test_a_claim_without_a_score_is_a_gap_even_if_another_one_about_its_place_goes_on(area) -> None:
    result = _run(area(), Club([COPY, SEVERE]), Gate({SEVERE[0]: "severe", COPY[0]: "budget"}))

    assert _outcomes(result) == {SEVERE[0]: "passed", COPY[0]: "not_scored"}
    assert dict(result.accounting.propositions_set_aside) == {"not_scored": 1}
    assert [gap["code"] for gap in result.producer_gaps if gap["scope_id"] == "club_claim_scoring"] == ["truncated"]


@pytest.mark.parametrize("bounces", [0, 2])
def test_a_set_aside_claim_that_the_lead_repeats_is_one_proposition(area, bounces) -> None:
    club = Club([SEVERE, MINOR])                                                     # the same answer after the challenge
    result = _run(area(), club, Gate({SEVERE[0]: "severe", MINOR[0]: "minor"}), bounces=bounces)

    assert club.challenged == [[SEVERE[0]]]                                          # nothing new to challenge
    assert result.accounting.propositions_emitted == 2
    assert dict(result.accounting.propositions_set_aside) == {"below_severity": 1}


@pytest.mark.parametrize("again", [[OPEN, TWIN], [TWIN, OPEN]], ids=["new_one_last", "new_one_first"])
@pytest.mark.parametrize("bounces", [0, 1, 2])
def test_a_claim_added_after_a_challenge_leaves_a_waiting_one_with_the_same_id_alone(area, again, bounces) -> None:
    club = Club([OPEN, SEVERE], again=again)
    result = _run(area(), club, Gate({OPEN[0]: "severe", SEVERE[0]: "no_route_found", TWIN[0]: "minor"}), bounces=bounces)

    assert all(texts == [OPEN[0]] for texts in club.challenged)
    assert _outcomes(result) == {OPEN[0]: "passed", SEVERE[0]: "no_route_found", TWIN[0]: "below_severity"}
    assert _blue(result) == {OPEN[0]: ("contradicts", True), SEVERE[0]: (None, False), TWIN[0]: (None, False)}
    assert len({prop.claim_id for prop in result.verifier_propositions}) == 3


@pytest.mark.parametrize("again", [[SEVERE, TWIN], [TWIN, SEVERE], [TWIN], [SEVERE]], ids=[
    "both", "both_turned_round", "only_the_other_one", "only_the_challenged_one"])
@pytest.mark.parametrize("bounces", [0, 1, 2])
def test_a_challenge_stays_with_its_statement_when_a_set_aside_one_has_the_same_claim_id(area, again, bounces) -> None:
    result = _run(area(), Club([SEVERE, TWIN], again=again), Gate({SEVERE[0]: "severe", TWIN[0]: "minor"}), bounces=bounces)

    kept = SEVERE in again
    assert _blue(result) == {TWIN[0]: (None, False), **({SEVERE[0]: ("contradicts", True)} if kept else {})}
    assert _outcomes(result) == {TWIN[0]: "below_severity", **({SEVERE[0]: "passed"} if kept else {})}
    assert len(_without_claim(result)) == (not kept)


def _unit(area: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, *, vetting: VettingSettings = VettingSettings(),
          review: bool = True, reach_questions: bool = False) -> SimpleNamespace:
    """The context of a unit in a run whose configuration has the shipped settings, or also asks about reachability."""
    jobs = deepcopy(toml_document(REPO_ROOT / "appsec-review.toml")["jobs"])
    if reach_questions:
        jobs["job_inference_security_review"]["settings"]["reach_judgments"]["enabled"] = True
    resolved = canonical_json({"jobs": {
        name: jobs[name] for name in ("job_independent_review_club", "job_inference_security_review")
        if review or name != "job_inference_security_review"}})
    digest = hashlib.sha256(resolved).hexdigest()
    configuration = area.run_root / "data" / "configuration"
    (configuration / "resolved.json").write_bytes(resolved)
    (configuration / "manifest.json").write_bytes(canonical_json({
        "schema": "appsec-review/run-configuration/2", "resolved_sha256": digest,
        "resolved": {"path": "resolved.json", "sha256": digest}}))
    monkeypatch.setattr(club_job, "_assemble_verified_scope", lambda _unit, _settings, _look=None: area.scope)
    monkeypatch.setattr(club_job, "_open_club_retrieval_core", lambda _unit, _scope: area.core)
    settings = parse_independent_club_settings(jobs["job_independent_review_club"]["settings"])
    unit_root = area.attempt_root / "steps" / "unit"
    unit_root.mkdir(parents=True)
    area.events = []
    return SimpleNamespace(
        unit_id="club.run_teams", unit_root=unit_root,
        output=lambda _name: {"manifest_sha256": area.scope.manifest_sha256, "read_view_sha256": area.scope.read_view_sha256},
        job=SimpleNamespace(
            run_root=area.run_root, attempt_root=area.attempt_root, metadata_root=area.run_root / "metadata",
            run_id=area.run_root.name, attempt_id=area.attempt_root.name, repository_root=REPO_ROOT, trigger="cli", orchestration={},
            resolved_config_sha256=digest, events=SimpleNamespace(write=lambda name, **row: area.events.append((name, row))),
            config=SimpleNamespace(job_id=club_job.JOB_ID, vetting=vetting, settings={}, typed_settings=settings)))


class Refusing(Club):
    """No model rates a claim."""

    def _rate(self, task: Any) -> ModelResult:
        raise ProviderError("Refused.", retryable=False, code="content_filter")


def _handler(name: str, infer: Any) -> Callable[[Any], Any]:
    return next(unit.handler for unit in club_job.build_job(infer=infer, repository_root=REPO_ROOT).units
                if unit.unit_id == name)


@pytest.mark.parametrize("step", ["board.assemble_board", "club.run_teams"])
def test_a_cpp_target_without_a_program_store_stops_the_club_before_its_first_call(area, monkeypatch, step) -> None:
    club, target = Club([SEVERE]), area("alpha/query.cpp")
    unit = _unit(target, monkeypatch)
    with pytest.raises(ReachabilityMissingError, match="stopped before its first model call"):
        _handler(step, club)(unit)
    assert club.calls == [] and list(unit.unit_root.iterdir()) == []


@pytest.mark.parametrize(("vetting", "limited"), [
    (VettingSettings(severities=SEVERITY_LEVELS, reachable_only=False), False),      # filters nothing: no gate
    (VettingSettings(allow_missing_reachability=True), True),
])
def test_a_run_that_allows_it_goes_on_without_a_store(area, monkeypatch, vetting, limited) -> None:
    target = area("alpha/query.cpp")
    result = _handler("board.assemble_board", Club([]))(_unit(target, monkeypatch, vetting=vetting))

    assert result["item_count"] == 1
    ready, = [row for name, row in target.events if name == "INDEPENDENT_CLUB_BOARD_READY"]
    assert bool(ready["reachability_limits"]) is limited


def test_a_run_that_filters_needs_the_settings_of_the_review_job(area, monkeypatch) -> None:
    club = Club([SEVERE])
    with pytest.raises(IntegrityError, match="has no job_inference_security_review"):
        _handler("board.assemble_board", club)(_unit(area(), monkeypatch, review=False))
    assert club.calls == []


def test_the_club_job_rates_its_propositions_before_the_challenge(area, monkeypatch) -> None:
    club, target = Club([SEVERE, MINOR]), area()
    unit = _unit(target, monkeypatch)
    published = _handler("club.run_teams", club)(unit)

    assert sorted(set(club.rated)) == sorted([SEVERE[0], MINOR[0]])
    assert club.challenged and all(texts == [SEVERE[0]] for texts in club.challenged)
    assert club.calls.index("rating") < next(number for number, role in enumerate(club.calls) if "blue" in role)
    state = json.loads((target.run_root / published["artifact"]["path"]).read_text(encoding="utf-8"))
    outcomes = {row["neutral_predicate"]: state["issue_decisions"][row["proposition_id"]]["outcome"]
                for row in state["verifier_propositions"]}
    assert outcomes == {SEVERE[0]: "passed", MINOR[0]: "below_severity"}
    done, = [row for name, row in target.events if name == "INDEPENDENT_CLUB_TEAMS_COMPLETED"]
    assert done["propositions_set_aside"] == {"below_severity": 1}

    # Each rating says how it came about, exactly as the review job sees it, or that job would pay for all of them again.
    review = parse_inference_review_settings(
        toml_document(REPO_ROOT / "appsec-review.toml")["jobs"]["job_inference_security_review"]["settings"])
    assert [said["scored_with"] for said in state["issue_decisions"].values()] == [
        scored_with(review, VettingSettings(), REPO_ROOT)] * 2


@pytest.mark.parametrize("claims", [[TWIN, SEVERE], [SEVERE, TWIN]], ids=["mild_first", "severe_first"])
def test_the_club_job_rates_and_publishes_every_statement_about_one_place(area, monkeypatch, claims) -> None:
    club, target = Club(claims), area()
    published = _handler("club.run_teams", club)(_unit(target, monkeypatch))

    assert set(club.rated) == {SEVERE[0], TWIN[0]}
    assert club.challenged and all(texts == [SEVERE[0]] for texts in club.challenged)
    state = json.loads((target.run_root / published["artifact"]["path"]).read_text(encoding="utf-8"))
    rows = {row["neutral_predicate"]: row for row in state["verifier_propositions"]}
    assert {text: state["issue_decisions"][row["proposition_id"]]["outcome"] for text, row in rows.items()} == {
        SEVERE[0]: "passed", TWIN[0]: "below_severity"}
    assert rows[SEVERE[0]]["same_place_as"] == [rows[TWIN[0]]["proposition_id"]]
    assert len({row["claim_id"] for row in rows.values()}) == 2
    done, = [row for name, row in target.events if name == "INDEPENDENT_CLUB_TEAMS_COMPLETED"]
    assert (done["propositions_set_aside"], done["verifier_handoffs_emitted"], done["verifier_handoff_places"]) == (
        {"below_severity": 1}, 2, 1)


def test_the_club_job_publishes_what_the_lead_withdrew(area, monkeypatch) -> None:
    club, target = Club([SEVERE], again=[]), area()
    published = _handler("club.run_teams", club)(_unit(target, monkeypatch))

    state = json.loads((target.run_root / published["artifact"]["path"]).read_text(encoding="utf-8"))
    document, = state["reconciliations"]
    assert (document["outcome"], [row["neutral_predicate"] for row in document["withdrawn_propositions"]]) == (
        "no_claim", [SEVERE[0]])
    done, = [row for name, row in target.events if name == "INDEPENDENT_CLUB_TEAMS_COMPLETED"]
    assert (done["propositions_withdrawn"], done["verifier_handoffs_emitted"]) == (1, 0)


def test_a_club_of_one_area_stops_when_the_model_rates_none_of_its_claims(area, monkeypatch) -> None:
    claims = [(f"exec_sql builds part {number} of its query from raw.", *SEVERE[1:]) for number in range(12)]
    target = area()
    unit = _unit(target, monkeypatch)
    with pytest.raises(UnusableAnswersError, match="scoring stopped"):
        _handler("club.run_teams", Refusing(claims))(unit)
    assert list(unit.unit_root.iterdir()) == []


def test_a_club_whose_few_claims_have_no_rating_reports_that(area, monkeypatch) -> None:
    published = _handler("club.run_teams", Refusing([SEVERE, MINOR]))(_unit(area(), monkeypatch))

    assert published["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert [gap["reason"] for gap in published["gaps"] if gap["scope_id"] == "club_claim_scoring"] == [
        "club_claim_scoring_unrated: none of the claims of the club (2) has a rating: refused: 2. "
        "Those that are held as not scored were not vetted"]


def test_the_club_job_names_claims_that_its_deadline_left_open_only_once(area, monkeypatch) -> None:
    class Listening(ClubManager):
        def __init__(self, **options: Any) -> None:
            super().__init__(**options)
            named.append(options["check_ratings"]([("area", RATINGS["minor"]), ("area", RATINGS["stopped"])]))

    named: list[str | None] = []
    monkeypatch.setattr(club_job, "ClubManager", Listening)
    _handler("club.run_teams", Club([MINOR]))(_unit(area(), monkeypatch))
    assert named == [None]


def test_a_club_whose_few_claims_another_try_can_rate_stops(area, monkeypatch) -> None:
    class Failing(Club):
        def _rate(self, task: dict[str, Any]) -> ModelResult:
            if any(issue["statement"] == MINOR[0] for issue in task["issues"]):
                raise ModelTimeout("no reply")
            raise ProviderError("Refused.", retryable=False, code="content_filter")

    unit = _unit(area(), monkeypatch)
    with pytest.raises(UnusableAnswersError, match=r"claims of the club \(2\) has a rating: refused: 1, timeout: 1"):
        _handler("club.run_teams", Failing([SEVERE, MINOR]))(unit)
    assert list(unit.unit_root.iterdir()) == []
