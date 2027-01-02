"""The rating before vetting: one answer per issue, no failure reads as harmless, and a restart repeats no request."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path
import re
import sqlite3
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.config.vetting import SEVERITY_LEVELS, VettingSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import (
    ExecutionLimit, ModelTimeout, ModelTokenCapExceeded, PromptLimitExceeded, ProviderError,
)
from appsec_review.inference.recording import request_key
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.review import pre_vetting, scoring_total
from appsec_review.review.budget import JobBudget
from appsec_review.review.issue_scores import SAME_AGAIN, combined, in_scope, score_counts, settled
from appsec_review.review.lead_first_check import LeadCheckOutageError, ScoringLimitError, UnusableAnswersError
from appsec_review.review.lead_triage import request_sha256
from appsec_review.review.references import CweConsequence, CweEntry, CweReference
from appsec_review.review.pre_vetting import (
    IssueLocation, PreVettingScore, ScoringIssue, SourceExcerpt, check_scored, issues_from_package, score_issues,
)
from appsec_review.runtime.oom_guard import is_fail_closed_exception
from tests.config_support import toml_document

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(ROOT / "docs/schemas/inference-security-review")
RESULT = "appsec-review/pre-vetting-score-result/1"
MAIN, SECOND = "gemini-4-hydrogen", "claude-haiku-5.5"
OPINION = "claude-sonnet-5-5"           # of first_check.second_opinion_profile
READ_REFERENCE = pre_vetting._reference        # ``fresh`` puts a small catalog in its place
EXCERPT = SourceExcerpt("src/a.c", 10, 12, ("10| read(size);", "11| copy(buffer, size);", "12| done();"), "main")


@pytest.fixture(scope="module")
def settings() -> Any:
    raw = toml_document(ROOT / "appsec-review.toml")["jobs"]["job_inference_security_review"]["settings"]
    raw["models"]["first_check"]["model"] = MAIN
    raw["first_check"]["outage_fallback_model"] = SECOND
    return parse_inference_review_settings(raw)


@pytest.fixture(autouse=True)
def fresh(monkeypatch) -> None:
    monkeypatch.setattr(pre_vetting, "_reaches", {})
    monkeypatch.setattr(pre_vetting, "_reference", lambda _run_root: CweReference("mitre_catalog", {
        "CWE-787": CweEntry("CWE-787", "Out-of-bounds Write", "Base", (CweConsequence(
            1, ("Integrity",), ("Execute Unauthorized Code or Commands",)),)),
        "CWE-125": CweEntry("CWE-125", "Out-of-bounds Read", "Base", (CweConsequence(
            1, ("Integrity",), ("Modify Memory",)),))}, snapshot_id="cwe", consequences_indexed=True))
    monkeypatch.setattr("appsec_review.review.lead_triage._pause", lambda _execution, _seconds: None)


def _context(tmp_path: Path, settings: Any, infer: Callable[..., ModelResult], attempt: str = "attempt_0001") -> Any:
    return SimpleNamespace(
        run_root=tmp_path, run_id="2026-12-27-0001", attempt_id=attempt, repository_root=ROOT, infer=infer,
        schemas=SCHEMAS, allow_new_calls=True, response_remediation_attempts=1, _abort_event=threading.Event(),
        budget=JobBudget(tmp_path / attempt / "budget", settings.budgets))


def _issue(number: int, **values: Any) -> ScoringIssue:
    return ScoringIssue(f"claim-{number:03d}", **{
        "weakness": None, "statement": f"statement {number}", "locations": (IssueLocation("src/a.c", 11, 11),),
        "excerpts": (EXCERPT,), **values})


class _Model:
    """Rates each issue with ``rate(statement number)``; ``None`` leaves the item out, a dict changes the item."""

    def __init__(self, rate: Callable[[int], Any] = lambda _number: "high") -> None:
        self.rate, self.requests, self._lock = rate, [], threading.Lock()

    def __call__(self, request: Any, *, timeout_seconds: int) -> ModelResult:
        with self._lock:
            self.requests.append(request)
        items = []
        for issue in request.task_input["issues"]:
            rated = self.rate(int(issue["statement"].split()[-1]))
            if rated is not None:
                items.append({"issue_id": issue["issue_id"], "lines": [f"{label}:11" for label in issue["sources"]],
                              "reason": "It writes outside the buffer.", "severity": "high", "ceiling": None,
                              "depends_on": None,
                              **(rated if isinstance(rated, dict) else {"severity": rated})})
        return ModelResult({"schema": RESULT, "items": items}, input_tokens=100, output_tokens=10)


def _score(context: Any, settings: Any, numbers: Any, scope: str = "package-1", **values: Any) -> dict[str, PreVettingScore]:
    return score_issues(context, settings, scope_id=scope, lane="hunt", issues=[_issue(n) for n in numbers], **values)


def _failing(model: _Model, fails: Callable[[Any], Exception | None]) -> Callable[..., ModelResult]:
    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if (error := fails(request)) is not None:
            raise error
        return model(request, timeout_seconds=timeout_seconds)
    return infer


def _numbers(request: Any) -> list[int]:
    return [int(issue["statement"].split()[-1]) for issue in request.task_input["issues"]]


def _events(run_root: Path, name: str) -> list[dict[str, Any]]:
    rows = map(json.loads, (run_root / "data/logs/pipeline.jsonl").read_text().splitlines())
    return [row["details"] for row in rows if row["event_type"] == name]


def _refusal() -> ProviderError:
    return ProviderError("no", retryable=False, code="content_filter")


def _network() -> ProviderError:
    return ProviderError("connection failed", retryable=True, code="network")


def test_each_issue_gets_one_rating_and_a_range_keeps_both_ends(tmp_path, settings) -> None:
    ratings = {1: "critical", 2: "low", 3: {"severity": "medium", "ceiling": "high", "depends_on": "who calls it"},
               4: {"severity": "low", "ceiling": "low"}}
    model = _Model(ratings.__getitem__)

    scores = score_issues(_context(tmp_path, settings, model), settings, scope_id="package-1", lane="hunt",
                          issues=[_issue(1, weakness="CWE-787"), *(_issue(number) for number in (4, 3, 2))])

    assert {key: (score.floor, score.ceiling) for key, score in scores.items()} == {
        "claim-001": ("critical", "critical"), "claim-002": ("low", "low"), "claim-003": ("medium", "high"),
        "claim-004": ("low", "low")}
    assert {(score.status, score.model) for score in scores.values()} == {("scored", MAIN)}
    request, = model.requests
    assert request.role == "pre_vetting_scorer"
    assert request.task_input["issues"][0] == {
        "issue_id": "I1", "weakness": "CWE-787: Out-of-bounds Write", "usual_impact": "critical",
        "statement": "statement 1", "reasoning": None, "locations": ["src/a.c:11"], "sources": ["S1"]}
    assert request.task_input["sources"]["S1"]["text"] == list(EXCERPT.lines)


def test_a_restart_sends_exactly_the_same_requests_in_batches_of_one_package(tmp_path, settings) -> None:
    def requests(attempt: str, numbers: list[int], first: str) -> list[str]:
        model = _Model()
        context = _context(tmp_path / attempt, settings, model, attempt)
        for scope in (first, "package-2" if first == "package-1" else "package-1"):
            _score(context, settings, [number + 100 * (scope == "package-2") for number in numbers], scope)
        assert "attempt_000" not in "".join(json.dumps(r.task_input) + r.cell_id for r in model.requests)
        return sorted(json.dumps([request.cell_id, request_sha256(request), request.task_input], sort_keys=True)
                      for request in model.requests)

    numbers = list(range(45))
    before = requests("attempt_0001", numbers, "package-1")

    assert before == requests("attempt_0002", numbers[::-1], "package-2")
    assert sorted(len(json.loads(text)[2]["issues"]) for text in before) == [5, 5, 20, 20, 20, 20]


def test_a_later_attempt_asks_only_about_new_and_changed_issues(tmp_path, settings) -> None:
    def attempt(name: str, issues: list[ScoringIssue]) -> tuple[list[tuple[str, list[int]]], dict[str, PreVettingScore]]:
        model = _Model(lambda _number: "medium")
        scores = score_issues(_context(tmp_path, settings, model, name), settings, scope_id="package-1", lane="hunt",
                              issues=issues)
        return [(request.model, _numbers(request)) for request in model.requests], scores

    issues = [_issue(1, reported="high"), _issue(2), _issue(3)]
    asked, before = attempt("attempt_0001", issues)
    assert asked == [(MAIN, [1, 2, 3]), (OPINION, [1])]

    issues[2] = replace(issues[2], excerpts=(replace(EXCERPT, lines=(*EXCERPT.lines[:2], "12| stop();")),))
    asked, after = attempt("attempt_0002", [_issue(0), *issues])

    assert asked == [(MAIN, [0, 3])]            # not the second opinion on issue 1 either
    assert [after[key] for key in ("claim-001", "claim-002")] == [before[key] for key in ("claim-001", "claim-002")]
    assert _events(tmp_path, "PRE_VETTING_ESTIMATED")[-1]["stored_answers"] == 2


def test_a_restart_sends_the_open_batches_of_a_partly_answered_package_unchanged(tmp_path, settings) -> None:
    settings = replace(settings, pre_vetting=replace(settings.pre_vetting, batch_size=2))
    asked = []
    for attempt in ("attempt_0001", "attempt_0002"):
        model = _Model(lambda number: None if number in (2, 4) else "high")
        _score(_context(tmp_path, settings, model, attempt), settings, range(1, 5))
        asked.append({(request_key(request)[0], tuple(_numbers(request))) for request in model.requests})

    first, again = asked
    assert {numbers for _key, numbers in first} == {(1, 2), (2,), (3, 4), (4,)}
    assert {numbers for _key, numbers in again} == {(2,), (4,)} and again < first
    assert [row["calls"] for row in _events(tmp_path, "PRE_VETTING_ESTIMATED")] == [2, 2]


@pytest.mark.parametrize("wrong", [None, {"severity": "severe"}, {"reason": "  "},
                                   {"severity": "high", "ceiling": "low", "depends_on": "who calls it"}])
def test_an_issue_without_a_valid_answer_is_asked_again_and_then_unscored(wrong, tmp_path, settings) -> None:
    model = _Model(lambda number: wrong if number == 2 else "low")

    scores = _score(_context(tmp_path, settings, model), settings, range(1, 5))

    assert Counter(score.status for score in scores.values()) == {"scored": 3, "unscored": 1}
    assert (scores["claim-002"].floor, scores["claim-002"].ceiling, scores["claim-002"].model) == (None, None, None)
    assert "no valid answer" in scores["claim-002"].reason
    assert sum(_numbers(request) == [2] for request in model.requests) >= 1


@pytest.mark.parametrize(("lines", "repaired", "status"), [
    (["S1:11"], None, "scored"), ([], ["S1:11"], "scored"), (["S1:99"], ["S2:11"], "unscored"), ([], [], "unscored")])
def test_a_rating_that_keeps_an_issue_out_needs_a_shown_source_line(lines, repaired, status, tmp_path, settings) -> None:
    asked = Counter()

    def rate(number: int) -> dict[str, Any]:
        asked[number] += 1
        return {"severity": "medium", "lines": lines if asked[number] == 1 or repaired is None else repaired}

    score = _score(_context(tmp_path, settings, _Model(rate)), settings, (1,))["claim-001"]

    assert (score.status, score.ceiling, score.lines) == (
        ("scored", "medium", ("src/a.c:11",)) if status == "scored" else ("unscored", None, ()))
    assert (asked[1] == 1) == (repaired is None)


def test_a_low_rating_without_any_shown_source_is_no_rating_and_a_high_one_is(tmp_path, settings) -> None:
    model = _Model(lambda number: "low" if number == 1 else "high")

    scores = score_issues(_context(tmp_path, settings, model), settings, scope_id="package-1", lane="club",
                          issues=[_issue(number, excerpts=()) for number in (1, 2)])

    assert [scores[f"claim-00{number}"].status for number in (1, 2)] == ["unscored", "scored"]
    assert len(model.requests) == 1             # nothing it could cite, so asking again would not help


@pytest.mark.parametrize("serious", [{"reported": "High"}, {"weakness": "CWE-787"}])
@pytest.mark.parametrize(("second", "ceiling", "opinion"), [
    ("low", "medium", "confirmed"), ("critical", "critical", "raised"), (None, None, "missing"),
    ({"severity": "low", "lines": []}, None, "missing")])
def test_a_low_rating_of_what_a_tool_or_its_type_calls_serious_needs_a_second_model(
        second, ceiling, opinion, serious, tmp_path, settings) -> None:
    model = _Model()
    model.rate = lambda _number: "medium" if model.requests[-1].model == MAIN and len(model.requests) == 1 else second

    issues = [_issue(1, **serious), _issue(2, reported="medium")]
    scores = score_issues(_context(tmp_path, settings, model), settings, scope_id="package-1", lane="club", issues=issues)

    assert (scores["claim-001"].ceiling, scores["claim-001"].second_opinion) == (ceiling, opinion)
    assert (scores["claim-002"].ceiling, scores["claim-002"].second_opinion) == ("medium", None)
    first, again = model.requests[:2]
    assert (_numbers(first), _numbers(again), again.model) == ([1, 2], [1], OPINION)
    assert again.task_input["copy"] == "B" and again.cell_id != first.cell_id
    assert again.task_input["issues"] == first.task_input["issues"][:1]       # nothing about the first answer
    assert again.task_input.keys() - first.task_input.keys() == {"copy"}
    assert "reported" not in json.dumps([first.task_input, again.task_input])


@pytest.mark.parametrize(("second", "ceiling", "opinion"), [
    ("low", "high", "confirmed"), ("critical", "critical", "raised"), (None, None, "missing")])
def test_where_only_critical_is_vetted_one_high_rating_alone_sets_nothing_aside(
        second, ceiling, opinion, tmp_path, settings) -> None:
    vetting, model = VettingSettings(("critical",)), _Model()
    model.rate = lambda number: ("high" if number == 1 else "medium") if len(model.requests) == 1 else second

    scores = _score(_context(tmp_path, settings, model), settings, (1, 2), vetting=vetting)     # no tool reported them

    first, unasked = scores["claim-001"], scores["claim-002"]
    assert (first.ceiling, first.second_opinion) == (ceiling, opinion)
    assert (first.status, vetting.admits(first.floor, first.ceiling)) == {
        "confirmed": ("scored", False), "raised": ("scored", True), "missing": ("unscored", True)}[opinion]
    assert (unasked.status, unasked.ceiling, unasked.second_opinion) == ("scored", "medium", None)
    assert [_numbers(request) for request in model.requests[:2]] == [[1, 2], [1]]
    assert _events(tmp_path, "PRE_VETTING_ESTIMATED")[0]["second_opinions_at_most"] == 2


@pytest.mark.parametrize(("lane", "weakness", "goes_on", "counted"), [
    ("hunt", "CWE-787", True, {"kept_critical_type": 1}),
    ("lead", "CWE-787", True, {"kept_critical_type": 1}),
    ("club", "CWE-787", False, {"set_aside_critical_type": 1, "set_aside_critical_type_CWE-787": 1}),
    ("hunt", "CWE-125", False, {})])        # its usual impact is high
def test_two_low_ratings_set_a_usually_critical_type_aside_only_outside_hunt_and_lead_claims(
        lane, weakness, goes_on, counted, tmp_path, settings) -> None:
    model = _Model(lambda _number: "medium")

    score = score_issues(_context(tmp_path, settings, model), settings, scope_id="package-1", lane=lane,
                         issues=[_issue(1, weakness=weakness)])["claim-001"]

    assert (score.floor, score.ceiling, score.second_opinion) == ("medium", "medium", "confirmed")
    assert in_scope(score, VettingSettings()) is score.document()["goes_on"] is goes_on
    assert ("CWE-787 usually has a critical impact" in score.reason) is goes_on
    details, = _events(tmp_path, "PRE_VETTING_SCORED")
    assert {key: value for key, value in details.items() if "critical_type" in key} == counted


def test_a_usually_critical_type_also_keeps_a_claim_with_a_low_library_score_or_an_id_that_comes_twice(
        tmp_path, settings) -> None:
    scores = score_issues(_context(tmp_path, settings, _Model(lambda _number: "low")), settings, scope_id="package-1",
                          lane="hunt", issues=[_issue(1), _issue(1, statement="statement 2", weakness="CWE-787")])

    joined = combined(_given("low", basis="cvss"), scores["claim-001"])
    assert (joined.ceiling, joined.critical_type, in_scope(joined, VettingSettings())) == ("low", "CWE-787", True)
    assert not in_scope(_given("low", basis="cvss"), VettingSettings())


def test_a_rating_that_reaches_the_setting_or_a_setting_with_all_levels_asks_no_second_time(tmp_path, settings) -> None:
    for name, vetting, rated in (("a", VettingSettings(), "high"), ("b", VettingSettings(SEVERITY_LEVELS), "info")):
        model = _Model(lambda _number, rated=rated: {"severity": rated, "lines": []})
        scores = score_issues(_context(tmp_path / name, settings, model), settings, scope_id="package-1", lane="lead",
                              issues=[_issue(1, reported="critical")], vetting=vetting)
        assert (scores["claim-001"].ceiling, len(model.requests)) == (rated, 1)


def test_a_known_exploited_issue_is_never_rated_below_high(tmp_path, settings) -> None:
    model = _Model(lambda _number: {"severity": "low", "lines": []})

    score = score_issues(_context(tmp_path, settings, model), settings, scope_id="package-1", lane="lead",
                         issues=[_issue(1, reported="critical", known_exploited=True)])["claim-001"]

    assert (score.floor, score.ceiling, len(model.requests)) == ("high", "high", 1)
    assert "exploited" not in json.dumps(model.requests[0].task_input)


def test_a_declined_item_is_asked_again_and_gives_no_rating(tmp_path, settings) -> None:
    declined = {"severity": "info", "lines": [], "reason": "Targeted vulnerability assessment declined. Not assessed."}
    answers = iter([declined])
    model = _Model(lambda number: next(answers, "low") if number == 2 else "high")
    scores = _score(_context(tmp_path, settings, model), settings, (1, 2, 3))
    assert [_numbers(request) for request in model.requests] == [[1, 2, 3], [2]]
    assert [scores[f"claim-{n:03d}"].floor for n in (1, 2, 3)] == ["high", "low", "high"]


def _given(severity: str, **values: Any) -> PreVettingScore:
    return PreVettingScore("CVE-1", "scored", severity, severity, None, "A reason.", **values)


def test_a_cvss_score_stands_without_lines_and_without_a_second_opinion() -> None:
    vetting = VettingSettings()

    left_out = settled(_given("medium", basis="cvss"), vetting, reported="high")
    assert (left_out.status, left_out.ceiling, vetting.admits(left_out.floor, left_out.ceiling)) == ("scored", "medium", False)
    unbacked = settled(_given("medium"), vetting, reported="high")
    assert (unbacked.status, unbacked.cause) == ("unscored", "no_source_line")
    single = settled(_given("medium", lines=("src/a.c:1",)), vetting, reported="high")
    assert (single.second_opinion, single.cause) == ("missing", "second_opinion_missing")
    assert settled(_given("medium", lines=("src/a.c:1",)), vetting, reported="low").ceiling == "medium"
    assert settled(_given("medium", lines=("src/a.c:1",)), vetting, usual_impact="critical").second_opinion == "missing"
    known = settled(_given("medium", basis="cvss"), vetting, known_exploited=True)
    assert (known.floor, known.ceiling, known.basis) == ("high", "high", "cvss")
    assert known.document()["basis"] == "cvss" and _given("low").document()["basis"] == "model"
    with pytest.raises(ValueError, match="basis"):
        _given("medium", basis="guess")


def test_a_claim_with_a_library_vulnerability_gets_the_higher_of_both_scores() -> None:
    claim, library = _given("low", lines=("src/a.c:1",)), _given("high", basis="cvss")

    both = combined(claim, library)
    assert (both.floor, both.ceiling, both.basis, both.lines) == ("high", "high", "cvss", claim.lines)
    assert combined(replace(claim, ceiling="critical"), library).ceiling == "critical"
    missing = PreVettingScore("CVE-1", "unscored", None, None, None, "The advisory was withdrawn.", basis="cvss")
    assert [combined(*pair).status for pair in ((claim, missing), (missing, library))] == ["unscored"] * 2


def test_the_log_has_an_estimate_before_the_calls_and_counts_per_source_afterwards(tmp_path, settings) -> None:
    ratings = {1: "critical", 2: "low", 3: None, 4: {"severity": "medium", "ceiling": "high", "depends_on": "the caller"}}
    model = _Model(ratings.__getitem__)

    scores = score_issues(_context(tmp_path, settings, model), settings, scope_id="package-1", lane="hunt",
                          issues=[_issue(number, reported="high" if number == 2 else None) for number in ratings])

    rows = [json.loads(line) for line in (tmp_path / "data/logs/pipeline.jsonl").read_text().splitlines()]
    estimate, counted = rows[0], rows[-1]
    assert counted["details"].pop("duplicate_ids") == 0
    assert (estimate["event_type"], counted["event_type"]) == ("PRE_VETTING_ESTIMATED", "PRE_VETTING_SCORED")
    assert estimate["details"] == {"package_id": "package-1", "lane": "hunt", "issues": 4, "stored_answers": 0,
                                   "second_opinions_at_most": 1, "questions_at_most": 5, "calls": 1, "calls_at_most": 2,
                                   "run_questions_at_most": 5}
    counts = {key: value for key, value in counted["details"].items() if value}
    assert counts == {"package_id": "package-1", "lane": "hunt", "issues": 4, "critical": 1, "high": 1, "low": 1,
                      "unscored": 1, "unscored_invalid_output": 1, "ranges": 1, "second_opinions": 1}
    totals = score_counts([("hunt", score) for score in scores.values()] + [("lead", _given("high", basis="cvss"))])
    assert (totals["hunt"]["issues"], totals["lead"]["high"], totals["lead"]["from_cvss"]) == (4, 1, 1)


def _limited(settings: Any, questions: int) -> Any:
    return replace(settings, first_check=replace(settings.first_check, max_questions=questions))


def test_all_packages_and_jobs_of_a_run_count_together_and_nothing_counts_twice(tmp_path, settings) -> None:
    def rate(attempt: str, changed: str = "statement 4") -> list[int]:
        context = _context(tmp_path, settings, _Model(lambda number: "high" if number == 3 else "medium"), attempt)
        for scope, lane, issues in (("package-1", "hunt", [_issue(1, reported="high"), _issue(2)]),
                                    ("area-1", "club", [_issue(3, reported="high")]),
                                    ("package-2", "lead", [_issue(4, statement=changed)])):
            score_issues(context, settings, scope_id=scope, lane=lane, issues=issues)
        return [row["run_questions_at_most"] for row in _events(tmp_path, "PRE_VETTING_ESTIMATED")][-3:]

    # Claims 1 and 3 may each need a second opinion. After its rating claim 1 has got one, and claim 3 needs none.
    assert rate("attempt_0001") == [3, 5, 5]
    assert rate("attempt_0002") == [5, 5, 5]
    assert rate("attempt_0003", "another statement 4") == [5, 5, 6]


def test_a_run_stops_before_it_asks_more_than_the_limit_and_a_higher_one_asks_only_the_rest(tmp_path, settings) -> None:
    def rate(limit: int, lane: str, numbers: Any) -> tuple[list[int], Exception | None]:
        model, limited = _Model(), _limited(settings, limit)
        stopped = None
        try:
            score_issues(_context(tmp_path, limited, model), limited, scope_id=lane, lane=lane,
                         issues=[_issue(number) for number in numbers])
        except ScoringLimitError as error:
            stopped = error
        return sorted(number for request in model.requests for number in _numbers(request)), stopped

    assert rate(4, "hunt", range(3)) == ([0, 1, 2], None)
    asked, stopped = rate(4, "club", range(10, 13))
    assert asked == [] and is_fail_closed_exception(stopped)
    assert ("up to 6 scoring questions (claims of the club: 3; claims of the hunt: 3), and first_check.max_questions "
            "allows 4.") in str(stopped)
    assert rate(1, "hunt", range(3)) == ([], None)              # every answer is stored, so nothing is over the limit
    assert rate(5, "hunt", range(4)) == ([3], None)             # the stopped claims of the club didn't count
    assert rate(7, "club", range(10, 13)) == ([10, 11, 12], None)


def test_packages_that_are_rated_at_the_same_time_share_one_limit(tmp_path, settings) -> None:
    def rate(run: str, limit: int) -> list[Exception | None]:
        limited, model = _limited(settings, limit), _Model()
        context = _context(tmp_path / run, limited, model)
        with ThreadPoolExecutor(8) as pool:
            done = [pool.submit(_score, context, limited, (n, n + 100), f"package-{n}") for n in range(8)]
        assert len(model.requests) == sum(future.exception() is None for future in done)
        return [future.exception() for future in done if future.exception() is not None]

    assert rate("enough", 16) == []
    stopped, = rate("too-few", 15)
    assert isinstance(stopped, ScoringLimitError)


@pytest.fixture(params=["damaged", "read_only", "held"])
def unusable_count(request, tmp_path, monkeypatch) -> Any:
    """The file with the questions of the run, which nobody can write to."""
    monkeypatch.setattr(scoring_total, "WAIT_SECONDS", 0)
    scoring_total.ScoringTotal(tmp_path, "all").add("hunt", {"a claim": False}, asks=True)
    path = tmp_path / scoring_total.FILE
    if request.param == "damaged":
        path.write_bytes(b"not a database" * 100)
    elif request.param == "read_only":
        path.chmod(0o400)
    with closing(sqlite3.connect(path, isolation_level=None)) as other:
        if request.param == "held":
            other.execute("BEGIN IMMEDIATE")
        yield path


def test_a_count_that_cant_be_kept_stops_no_run_without_a_limit(tmp_path, settings, unusable_count) -> None:
    context = _context(tmp_path, settings, _Model())
    found = {**_score(context, settings, (1, 2)), **_score(context, settings, (3,), "package-2")}

    assert [score.ceiling for score in found.values()] == ["high"] * 3
    assert [row["run_questions_at_most"] for row in _events(tmp_path, "PRE_VETTING_ESTIMATED")] == [None, None]
    failed, = _events(tmp_path, "SCORING_QUESTION_COUNT_FAILED")
    assert failed["file"] == unusable_count.as_posix() and failed["error"]


def test_a_count_that_cant_be_kept_stops_a_run_with_a_limit(request, tmp_path, settings, unusable_count) -> None:
    model = _Model()
    damaged = "damaged" in request.node.name
    with pytest.raises(ScoringLimitError, match="No limit can be kept in this run any more" if damaged else
                       "Check that it can be written to and that no other process holds it. Then restart") as stopped:
        _score(_context(tmp_path, settings, model), _limited(settings, 100), (1, 2))
    assert str(unusable_count) in str(stopped.value) and is_fail_closed_exception(stopped.value) and not model.requests
    assert (tmp_path / scoring_total.MARK).exists() == damaged     # deleting a damaged file brings no question back


def _new_process(monkeypatch) -> None:
    monkeypatch.setattr(scoring_total, "_UNUSABLE", set())


def _counted(run_root: Path, limit: Any, *claims: str, log: Any = None) -> int | None:
    return scoring_total.ScoringTotal(run_root, limit, log).add("hunt", dict.fromkeys(claims, False), asks=True)


def test_a_count_that_failed_once_stays_unknown_for_the_rest_of_the_run(tmp_path, monkeypatch, unusable_count) -> None:
    monkeypatch.setattr(scoring_total, "_UNUSABLE", set())
    failures: list[dict[str, Any]] = []

    def log(_event: str, **details: Any) -> None:
        failures.append(details)

    assert _counted(tmp_path, "all", *map(str, range(20)), log=log) is None

    # What was wrong with the file is over, and another process counts.
    unusable_count.unlink()
    _new_process(monkeypatch)
    assert _counted(tmp_path, "all", "21", log=log) is None
    assert len(failures) == 2 and scoring_total.MARK in failures[1]["error"]
    _new_process(monkeypatch)
    with pytest.raises(ScoringLimitError, match="count of this run's questions is incomplete.*allows only 5.*to go on"):
        _counted(tmp_path, 5, "22")


@pytest.mark.parametrize("replaced", [False, True])
def test_a_count_whose_file_was_deleted_or_replaced_is_incomplete(tmp_path, monkeypatch, replaced) -> None:
    assert _counted(tmp_path, "all", "a", "b") == 2
    (tmp_path / scoring_total.FILE).unlink()
    if replaced:
        _counted(tmp_path / "other-run", "all", "c")
        (tmp_path / "other-run" / scoring_total.FILE).rename(tmp_path / scoring_total.FILE)

    with pytest.raises(ScoringLimitError, match="deleted or replaced"):
        _counted(tmp_path, 5, "d")
    assert _counted(tmp_path, "all", "d") is None
    _new_process(monkeypatch)
    assert _counted(tmp_path, "all", "e") is None


def test_a_mark_that_cant_be_written_leaves_the_count_unknown_in_this_process(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(scoring_total, "_UNUSABLE", set())
    _counted(tmp_path, "all", "a")
    (tmp_path / scoring_total.FILE).write_bytes(b"not a database" * 100)

    def full(*_args: Any, **_options: Any) -> None:
        raise OSError("no space left")

    monkeypatch.setattr(scoring_total, "atomic_json", full)
    failures: list[dict[str, Any]] = []
    for name in ("b", "c"):
        assert _counted(tmp_path, "all", name, log=lambda _event, **details: failures.append(details)) is None
    failed, = failures
    assert "a later one may count too few" in failed["effect"].lower() and "no space left" in failed["effect"]


def test_a_count_from_before_the_file_had_a_name_goes_on(tmp_path) -> None:
    _counted(tmp_path, "all", "a", "b")
    (tmp_path / scoring_total.WITNESS).unlink()
    with closing(sqlite3.connect(tmp_path / scoring_total.FILE)) as rows, rows:
        rows.execute("DROP TABLE made")
    assert (_counted(tmp_path, "all", "c"), _counted(tmp_path, 9, "d")) == (3, 4)


def test_the_limit_counts_the_second_opinions_that_narrow_severities_can_need(tmp_path, settings) -> None:
    vetting = VettingSettings(("critical",))        # then a rating of high alone sets nothing aside
    with pytest.raises(ScoringLimitError, match="up to 4 scoring questions"):
        _score(_context(tmp_path, settings, _Model()), _limited(settings, 3), (1, 2), vetting=vetting)

    model = _Model(lambda number: "high" if number == 1 else "low")
    context = _context(tmp_path, settings, model)
    _score(context, _limited(settings, 4), (1, 2), vetting=vetting)
    _score(context, _limited(settings, 5), (3,), "package-2", vetting=vetting)

    assert [_numbers(request) for request in model.requests] == [[1, 2], [1], [3]]


@pytest.mark.parametrize(("others", "asked", "status", "ceiling"), [
    (({},), 1, "scored", "low"),
    (({"statement": "statement 2"},), 2, "scored", "critical"),
    (({"statement": "statement 3"}, {}), 2, "unscored", None),
    (({"known_exploited": True},), 1, "scored", "high")])
def test_an_id_that_comes_twice_is_rated_per_content_and_never_lost(others, asked, status, ceiling, tmp_path, settings) -> None:
    model = _Model({1: "low", 2: "critical", 3: None, 9: "low"}.__getitem__)
    issues = [_issue(1), *(_issue(1, **values) for values in others), _issue(9)]

    scores = score_issues(_context(tmp_path, settings, model), settings, scope_id="package-1", lane="club", issues=issues)

    assert (scores["claim-001"].issue_id, scores["claim-001"].status, scores["claim-001"].ceiling) == (
        "claim-001", status, ceiling)
    assert (list(scores), scores["claim-009"].ceiling) == (["claim-001", "claim-009"], "low")
    assert len(_numbers(model.requests[0])) == asked + 1
    assert _events(tmp_path, "PRE_VETTING_DUPLICATE_ISSUE") == [{
        "package_id": "package-1", "lane": "club", "issue_id": "claim-001", "rows": len(others) + 1,
        "different_contents": asked}]
    assert _events(tmp_path, "PRE_VETTING_SCORED")[0]["duplicate_ids"] == 1


def test_what_one_model_refuses_the_other_one_rates(tmp_path, settings, monkeypatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr(pre_vetting._Questions, "_wait", lambda _self, seconds, _begun: waits.append(seconds))
    model, asked = _Model(), Counter()

    def fails(request: Any) -> Exception | None:
        asked[request.model] += 1
        if request.model == MAIN:
            return _refusal()
        return ProviderError("too many requests", retryable=True, code="rate_limit") if len(waits) < 2 else None

    scores = _score(_context(tmp_path, settings, _failing(model, fails)), settings, (1, 2))

    assert {(score.status, score.model) for score in scores.values()} == {("scored", SECOND)}
    assert (asked[MAIN], len(waits)) == (1, 2)      # the rate limit was waited for, and the refusal is not bought again


def test_refusals_while_the_other_model_is_gone_do_not_stop_the_job(tmp_path, settings) -> None:
    context = _context(tmp_path, settings, _failing(
        _Model(), lambda request: _refusal() if request.model == MAIN else _network()))

    for package in range(8):
        score = _score(context, settings, (1,), f"package-{package}")["claim-001"]
        assert (score.status, score.cause) == ("unscored", "provider_error")        # one of them didn't refuse


def _refused_with(**fallback: Any) -> ProviderError:
    error = _refusal()
    error.refusal_fallback = {"refused_models": [MAIN], "failed_models": [], **fallback}
    return error


@pytest.mark.parametrize(("main", "second", "cause"), [
    (_refusal, _refusal, "refused"),
    (_refusal, lambda: ModelTimeout("no reply"), "timeout"),
    (lambda: ModelTimeout("no reply"), _refusal, "timeout"),
    # What the call itself asked after the refusal
    (lambda: _refused_with(refused_models=[MAIN, SECOND]), _refusal, "refused"),
    (lambda: _refused_with(failed_models=[{"model": SECOND, "reason": "timeout"}]), _refusal, "refused"),
    (lambda: _refused_with(failed_models=[{"model": "a-third", "reason": "timeout"}]), _refusal, "timeout"),
    (lambda: _refused_with(stopped_by="execution_deadline"), _refusal, "timeout")])
def test_an_issue_counts_as_refused_only_if_every_model_refused_it(main, second, cause, tmp_path, settings) -> None:
    infer = _failing(_Model(), lambda request: main() if request.model == MAIN else second())
    score = _score(_context(tmp_path, settings, infer), settings, (1,))["claim-001"]
    assert (score.status, score.cause) == ("unscored", cause)


@pytest.mark.parametrize(("main", "second", "silent"), [
    (_refusal, lambda: ProviderError("No such model.", retryable=False, code="model_not_found"), f"{SECOND} (model_not_found)"),
    (lambda: ProviderError("No such model.", retryable=False, code="model_not_found"), _refusal, f"{MAIN} (model_not_found)"),
    (lambda: _refused_with(failed_models=[{"model": "a-third", "reason": "model_not_found"}]), _refusal,
     "a-third (model_not_found)")])
def test_a_reason_names_the_model_that_did_not_answer(main, second, silent, tmp_path, settings) -> None:
    infer = _failing(_Model(), lambda request: main() if request.model == MAIN else second())
    score = _score(_context(tmp_path, settings, infer), settings, (1,))["claim-001"]
    assert score.reason.endswith(f"; no answer from {silent}")
    with pytest.raises(UnusableAnswersError, match=re.escape(silent)):
        check_scored({"hunt": [{score.cause: 3}]}, settings, stage="claim_scoring", reasons=[(score.cause, score.reason)] * 3)
    with pytest.raises(UnusableAnswersError, match=r"12 of 12 .*Said about them: .*" + re.escape(silent)):
        check_scored({"hunt": [{score.cause: 12}]}, settings, stage="claim_scoring", reasons=[(score.cause, score.reason)] * 12)


def _too_large() -> ExecutionLimit:
    return ExecutionLimit("model_token_cap")        # the provider's own count, so nothing here could tell before


def _over_output() -> ModelTokenCapExceeded:
    return ModelTokenCapExceeded(ModelResult({"schema": RESULT, "items": []}, input_tokens=100, output_tokens=9000),
                                 tokens=9000, cap=8000)


@pytest.mark.parametrize("error", [
    _too_large, lambda: ExecutionLimit("input_byte_bound"), lambda: PromptLimitExceeded(tokens=9, cap=8),
    lambda: ModelTokenCapExceeded(ModelResult({"schema": RESULT, "items": []}, input_tokens=9, output_tokens=1),
                                  tokens=9, cap=8, dimension="input")])
def test_an_issue_that_is_too_large_for_every_model_is_told_from_a_used_up_budget(error, tmp_path, settings) -> None:
    asked: list[tuple[str, int]] = []

    def fails(request: Any) -> Exception:
        asked.append((request.model, len(request.task_input["sources"])))
        return error()

    score = _score(_context(tmp_path, settings, _failing(_Model(), fails)), settings, (1,))["claim-001"]
    assert (score.status, score.cause) == ("unscored", "request_too_large")
    assert asked == [(MAIN, 1), (SECOND, 1), (MAIN, 0), (SECOND, 0)]        # and without its source


def test_an_issue_that_no_request_has_room_for_costs_no_call(tmp_path, settings) -> None:
    small = replace(settings, models={**settings.models, settings.pre_vetting.model_profile: replace(
        settings.models[settings.pre_vetting.model_profile], max_input_tokens=1)})
    model = _Model()
    score = _score(_context(tmp_path, small, model), small, (1,))["claim-001"]
    assert (score.cause, model.requests) == ("request_too_large", [])


@pytest.mark.parametrize("error", [_too_large, _over_output])
def test_what_is_over_the_limit_of_one_model_is_rated_by_the_other(error, tmp_path, settings) -> None:
    infer = _failing(_Model(), lambda request: error() if request.model == MAIN else None)
    scores = _score(_context(tmp_path, settings, infer), settings, (1, 2))
    assert {(score.status, score.model) for score in scores.values()} == {("scored", SECOND)}


def test_an_issue_too_large_for_the_provider_is_asked_about_without_its_source(tmp_path, settings) -> None:
    infer = _failing(_Model(lambda _number: "high"), lambda request: _too_large() if request.task_input["sources"] else None)
    scores = _score(_context(tmp_path, settings, infer), settings, (1, 2))
    assert {score.cause for score in scores.values()}.isdisjoint({"request_too_large", "budget"})


@pytest.mark.parametrize(("main", "second", "cause"), [
    (_over_output, _over_output, "output_limit_every_try"),
    (_over_output, _refusal, "output_limit_every_try"),
    (_too_large, _refusal, "request_too_large"),
    (_refusal, _too_large, "request_too_large"),
    (_over_output, _too_large, "output_limit_every_try"),
    # The other model may answer after a restart
    (_too_large, lambda: ModelTimeout("no reply"), "timeout"),
    (lambda: ModelTimeout("no reply"), _too_large, "timeout"),
    (_over_output, lambda: ModelTimeout("no reply"), "timeout"),
    (lambda: ModelTimeout("no reply"), _over_output, "timeout")])
def test_a_limit_stands_as_the_cause_only_if_every_model_has_one(main, second, cause, tmp_path, settings) -> None:
    infer = _failing(_Model(), lambda request: main() if request.model == MAIN else second())
    score = _score(_context(tmp_path, settings, infer), settings, (1,))["claim-001"]
    assert (score.status, score.cause) == ("unscored", cause)
    assert (cause in SAME_AGAIN) == (cause != "timeout")


@pytest.mark.parametrize(("errors", "cause"), [
    ([_over_output, _over_output], "output_limit_every_try"),
    ([lambda: ModelTimeout("no reply"), _over_output], "model_token_limit"),
    ([_over_output, lambda: ModelTimeout("no reply")], "timeout")])
def test_the_output_limit_stands_only_when_every_try_met_it(errors, cause, tmp_path, settings) -> None:
    alone = replace(settings, first_check=replace(settings.first_check, outage_fallback_model=""),
                    retry=replace(settings.retry, retry_on_timeout=False))
    left = [*errors, *errors[-1:] * 3]
    infer = _failing(_Model(), lambda request: _over_output() if len(_numbers(request)) > 1 else left.pop(0)()
                     if _numbers(request) == [1] else None)
    scores = _score(_context(tmp_path, alone, infer), alone, (1, 2))        # a limit of both together is no try of one
    assert (scores["claim-001"].cause, scores["claim-002"].status) == (cause, "scored")


@pytest.mark.parametrize(("others", "asked"), [(_refusal, 3), (_too_large, 5)])     # too large: once more without the source
def test_an_answer_over_the_limit_gets_its_second_try_although_the_other_model_cannot_answer(
        others, asked, tmp_path, settings) -> None:
    calls: list[str] = []

    def fails(request: Any) -> Exception | None:
        calls.append(request.model)
        if request.model == SECOND:
            return others()
        return _over_output() if len(calls) < asked else None

    score = _score(_context(tmp_path, settings, _failing(_Model(lambda _number: "high"), fails)), settings, (1,))["claim-001"]
    assert (score.status, score.model, calls) == ("scored", MAIN, [MAIN, SECOND] * (asked // 2) + [MAIN])


def test_two_models_over_their_output_limit_are_two_tries(tmp_path, settings) -> None:
    calls: list[str] = []
    infer = _failing(_Model(), lambda request: calls.append(request.model) or _over_output())
    score = _score(_context(tmp_path, settings, infer), settings, (1,))["claim-001"]
    assert (score.cause, calls) == ("output_limit_every_try", [MAIN, SECOND])


def test_the_only_model_is_not_asked_again_about_an_issue_that_is_too_large_without_its_source(tmp_path, settings) -> None:
    alone = replace(settings, first_check=replace(settings.first_check, outage_fallback_model=""))
    asked: list[int] = []
    infer = _failing(_Model(), lambda request: asked.append(len(request.task_input["sources"])) or _too_large())
    score = _score(_context(tmp_path, alone, infer), alone, (1,))["claim-001"]
    assert (score.cause, asked) == ("request_too_large", [1, 0])


@pytest.mark.parametrize(("error", "cause"), [
    (_refusal, "second_opinion_refused"), (lambda: ModelTimeout("no reply"), "second_opinion_missing"),
    (_too_large, "request_too_large"), (_over_output, "output_limit_every_try")])
def test_a_refused_second_opinion_is_told_from_one_that_another_try_can_bring(error, cause, tmp_path, settings) -> None:
    asked: list[Any] = []

    def fails(request: Any) -> Exception | None:
        asked.append(request)
        return error() if len(asked) > 1 else None

    infer = _failing(_Model(lambda _number: "low"), fails)
    score, = score_issues(_context(tmp_path, settings, infer), settings, scope_id="package-1", lane="hunt",
                          issues=[_issue(1, reported="critical")]).values()
    assert (score.status, score.cause) == ("unscored", cause)


@pytest.mark.parametrize(("stand_in", "status", "cause"), [
    (MAIN, "unscored", "second_opinion_refused"), (SECOND, "scored", None)])
def test_a_second_rating_by_the_model_of_the_first_one_sets_no_claim_aside(
        stand_in, status, cause, tmp_path, settings, monkeypatch) -> None:
    monkeypatch.setattr("appsec_review.inference.refusal_fallback.resolve_refusal_fallback_models",
                        lambda *_args, **_options: (stand_in,))
    models = {**settings.models, "second_opinion": replace(
        settings.models["second_opinion"], provider="copilot-sdk", model="gemini-4-neon")}
    settings = replace(settings, models=models)
    model = _Model(lambda _number: "low")
    infer = _failing(model, lambda request: _refusal() if request.model == "gemini-4-neon" else None)

    score, = score_issues(_context(tmp_path, settings, infer), settings, scope_id="package-1", lane="club",
                          issues=[_issue(1, reported="high")]).values()

    assert [request.model for request in model.requests] == [MAIN, stand_in]
    assert (score.status, score.cause) == (status, cause)


@pytest.mark.parametrize("refused", [1, 2])               # their order follows from what they say
@pytest.mark.parametrize("error", [_refusal, _too_large])
def test_two_issues_with_one_id_count_as_refused_only_if_both_are(error, refused, tmp_path, settings) -> None:
    infer = _failing(_Model(lambda _number: None), lambda request: error() if refused in _numbers(request) else None)
    issues = [_issue(1, statement=f"statement {number}") for number in (1, 2)]
    score, = score_issues(_context(tmp_path, settings, infer), settings, scope_id="package-1", lane="hunt",
                          issues=issues).values()
    assert score.status == "unscored" and score.cause not in SAME_AGAIN


def test_one_refused_issue_does_not_cost_its_neighbours_their_rating(tmp_path, settings) -> None:
    model = _Model()
    infer = _failing(model, lambda request: _refusal() if 3 in _numbers(request) else None)

    scores = _score(_context(tmp_path, settings, infer), settings, range(8))

    assert [key for key, score in scores.items() if score.status == "unscored"] == ["claim-003"]
    assert scores["claim-003"].reason == pre_vetting.CAUSES["refused"]
    assert {score.model for score in scores.values()} == {MAIN, None}


def test_too_many_claims_without_a_usable_answer_end_the_job_and_a_restart_asks_only_about_them(tmp_path, settings) -> None:
    refusing = _failing(_Model(), lambda request: _refusal() if any(number > 1 for number in _numbers(request)) else None)
    context = _context(tmp_path, settings, refusing)
    for _again in range(2):                     # a package that is rated again counts once
        _score(context, settings, range(6))
    _score(context, settings, range(10, 14), "package-2")
    with pytest.raises(UnusableAnswersError, match="scoring stopped: 11 of 13 claims have no usable answer") as stopped:
        _score(context, settings, range(20, 23), "package-3")
    model = _Model()
    context = _context(tmp_path, settings, model, "attempt_0002")
    scores = {**_score(context, settings, range(6)), **_score(context, settings, range(10, 14), "package-2"),
              **_score(context, settings, range(20, 23), "package-3")}

    assert is_fail_closed_exception(stopped.value)
    assert {number for request in model.requests for number in _numbers(request)}.isdisjoint({0, 1})
    assert {score.status for score in scores.values()} == {"scored"}


def test_a_model_that_breaks_late_ends_the_job_although_most_claims_have_a_rating(tmp_path, settings) -> None:
    broken: list[Any] = []
    context = _context(tmp_path, settings, _failing(_Model(), lambda _request: _refusal() if broken else None))
    for package in range(12):
        _score(context, settings, range(20), f"package-{package}")
    broken.append(True)
    _score(context, settings, range(500, 510), "package-late")
    _score(context, settings, range(510, 520), "package-later")     # 20 of 100, but only two packages
    with pytest.raises(UnusableAnswersError, match="scoring stopped: 21 of 100 claims in a row have no usable answer"):
        score_issues(context, settings, scope_id="package-0", lane="hunt",      # a changed claim is one of the last
                     issues=[_issue(0, statement="another statement 0")])


@pytest.mark.parametrize("before", [0, 12], ids=["at_the_start", "late"])
def test_one_package_that_no_model_answers_about_does_not_end_the_job(before, tmp_path, settings) -> None:
    refusing = _failing(_Model(), lambda request: _refusal() if any(number >= 500 for number in _numbers(request)) else None)
    context = _context(tmp_path, settings, refusing)
    for package in range(before):
        _score(context, settings, range(20), f"package-{package}")

    odd = _score(context, settings, range(500, 530), "package-odd")
    others = [_score(context, settings, (*range(19), 500), f"package-after-{package}") for package in range(3)]

    assert {score.status for score in odd.values()} == {"unscored"}
    assert [Counter(score.status for score in found.values()) for found in others] == [{"scored": 19, "unscored": 1}] * 3


def test_refused_claims_that_are_spread_over_the_packages_do_not_end_the_job(tmp_path, settings) -> None:
    refusing = _failing(_Model(), lambda request: _refusal() if 7 in _numbers(request) else None)
    context = _context(tmp_path, settings, refusing)

    scores = [_score(context, settings, range(10), f"package-{package}") for package in range(15)]

    assert [found["claim-007"].status for found in scores] == ["unscored"] * 15


def test_the_share_counts_only_answers_that_a_model_owed_and_that_decide_something(tmp_path, settings) -> None:
    refused = _failing(_Model(), lambda _request: _refusal())
    uncited = _Model(lambda _number: {"severity": "low", "lines": []})
    for name, infer, vetting, values in (("every-severity", refused, VettingSettings(SEVERITY_LEVELS), {}),
                                         ("nothing-to-cite", uncited, VettingSettings(), {"excerpts": ()})):
        scores = score_issues(_context(tmp_path / name, settings, infer), settings, scope_id="package-1", lane="club",
                              issues=[_issue(number, **values) for number in range(12)], vetting=vetting)
        assert {score.status for score in scores.values()} == {"unscored"}


def test_a_second_opinion_that_nobody_could_ask_for_is_not_the_models_fault(tmp_path, settings) -> None:
    model = _Model(lambda _number: "low")

    scores = score_issues(_context(tmp_path, settings, model), settings, scope_id="package-1", lane="lead",
                          issues=[_issue(number, reported="high") for number in range(12)],
                          stop=lambda: bool(model.requests))

    assert len(model.requests) == 1
    assert {(score.status, score.second_opinion, score.cause) for score in scores.values()} == {
        ("unscored", "missing", "stopped")}


def test_the_second_model_answers_while_the_first_is_gone(tmp_path, settings) -> None:
    model, tried = _Model(), Counter()

    def gone(request: Any) -> Exception | None:
        tried[request.model] += 1
        return _network() if request.model == MAIN else None

    context = _context(tmp_path, settings, _failing(model, gone))
    for package in range(12):
        scores = _score(context, settings, (2 * package, 2 * package + 1), f"package-{package}")
        assert {score.model for score in scores.values()} == {SECOND}
    # After GONE_AFTER lost conversations the second model is asked first and the first one costs no time any more.
    assert tried[SECOND] == 12
    assert tried[MAIN] <= pre_vetting.GONE_AFTER * settings.retry.max_attempts


@pytest.mark.parametrize("answered", [0, 3])
def test_both_models_gone_stops_the_job(answered: int, tmp_path, settings, monkeypatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr(pre_vetting._Questions, "_wait", lambda _self, seconds, _begun: waits.append(seconds))
    model = _Model()
    context = _context(tmp_path, settings,
                       _failing(model, lambda _request: _network() if len(model.requests) >= answered else None))
    for package in range(answered):
        assert _score(context, settings, (package,), f"package-{package}")[f"claim-00{package}"].status == "scored"

    with pytest.raises(LeadCheckOutageError, match=f"{MAIN}, {SECOND}"):
        _score(context, settings, (8, 9), "package-last")
    assert waits


def test_models_that_only_time_out_stop_the_job_after_a_few_questions(tmp_path, settings) -> None:
    context = _context(tmp_path, settings, _failing(_Model(), lambda _request: ModelTimeout("no reply")))

    assert _score(context, settings, (1,))["claim-001"].reason == (
        f"{pre_vetting.CAUSES['timeout']}; no answer from {SECOND} (timeout), {MAIN} (timeout)")
    with pytest.raises(LeadCheckOutageError):
        for package in range(3):
            _score(context, settings, (1,), f"package-{package}")


def test_a_rate_limit_is_waited_for_and_neither_changes_the_model_nor_loses_a_rating(tmp_path, settings, monkeypatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr(pre_vetting._Questions, "_wait", lambda _self, seconds, _begun: waits.append(seconds))
    model, limited = _Model(), Counter()

    def limit(request: Any) -> Exception | None:
        limited[request.model] += 1
        return ProviderError("too many requests", retryable=True, code="rate_limit") if len(waits) < 20 else None

    scores = _score(_context(tmp_path, settings, _failing(model, limit)), settings, range(3))

    assert {(score.status, score.model) for score in scores.values()} == {("scored", MAIN)} and len(waits) == 20


def test_a_stopped_review_asks_nothing_more_and_says_so(tmp_path, settings) -> None:
    model = _Model()
    scores = _score(_context(tmp_path, settings, model), settings, range(3), stop=lambda: True)

    assert not model.requests
    assert {(score.status, score.reason) for score in scores.values()} == {
        ("unscored", pre_vetting.CAUSES["stopped"])}


def test_many_packages_at_once_keep_their_own_answers(tmp_path, settings) -> None:
    together = threading.Barrier(8, timeout=20)

    def rate(number: int) -> str:
        return "critical" if number % 2 else "low"

    model = _Model(rate)

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        together.wait()                         # passes only when eight calls are out at the same time
        return model(request, timeout_seconds=timeout_seconds)

    context = _context(tmp_path, settings, infer)
    with ThreadPoolExecutor(8) as pool:
        found = list(pool.map(lambda n: _score(context, settings, (n,), f"package-{n}"), range(8)))

    assert [scores[f"claim-{n:03d}"].floor for n, scores in enumerate(found)] == [rate(n) for n in range(8)]


def test_an_issue_too_large_for_a_request_keeps_the_source_at_its_own_place(tmp_path, settings) -> None:
    far = SourceExcerpt("src/b.c", 1, 9000, tuple(f"{n}| filler(value_{n}, value_{n}, value_{n}, value_{n});" for n in range(1, 9001)))
    model = _Model()

    scores = score_issues(_context(tmp_path, settings, model), settings, scope_id="package-1", lane="lead",
                          issues=[_issue(1, excerpts=(EXCERPT, far))])

    assert scores["claim-001"].status == "scored"
    assert [row["path"] for row in model.requests[0].task_input["sources"].values()] == ["src/a.c"]


def test_a_low_rating_of_an_issue_whose_source_did_not_fit_keeps_it_in_scope(tmp_path, settings) -> None:
    wide = SourceExcerpt("src/a.c", 1, 9000, tuple(f"{n}| filler(value_{n}, value_{n}, value_{n}, value_{n});" for n in range(1, 9001)))
    model = _Model(lambda _number: {"severity": "low", "lines": ["S1:11"]})

    score = score_issues(_context(tmp_path, settings, model), settings, scope_id="package-1", lane="lead",
                         issues=[_issue(1, excerpts=(wide,))])["claim-001"]

    assert [request.task_input["sources"] for request in model.requests] == [{}]
    assert (score.status, score.lines, VettingSettings().admits(score.floor, score.ceiling)) == ("unscored", (), True)
    assert "without a source line" in score.reason


@pytest.mark.parametrize(("lane", "named", "reported", "exploited"), [
    ("lead", ("lead:1",), "medium", False), ("lead", ("lead:2",), "high", True), ("lead", ("function:x",), "high", True),
    ("hunt", ("function:x",), None, False)])
def test_issues_carry_what_tools_reported_about_them(lane, named, reported, exploited) -> None:
    claim = SimpleNamespace(claim_id="claim-1", statement="The size is not checked.", weakness_cwe="CWE-787",
                            security_predicate=None, affected_entities=named)
    context = SimpleNamespace(location=lambda _entity: None, package_view=lambda _work: SimpleNamespace(document={
        "source": [], "lane": lane, "leads": [{"ref": "lead:1", "severity": "medium"},
                                              {"ref": "lead:2", "severity": "high", "admission": ["kev_listed"]}]}))

    issue, = issues_from_package(context, object(), [(claim, [])])

    assert (issue.reported, issue.known_exploited) == (reported, exploited)


def test_issues_hold_what_the_finder_said_once_and_the_places_of_the_claim() -> None:
    proposal = {"mechanism": "The size is\nnot checked.", "trigger": "not stated by the analyst",
                "suspected_consequence": "The copy leaves the buffer.",
                "attacker_entry": {"control": "the size field", "entity_id": None, "preconditions": ["a connection"]},
                "poc_basis": {"preconditions": ["a connection"], "trigger": [{"field": "size", "constraint": "> 64"}],
                              "expected_observation": "a crash"}, "affected_entities": ["function:x"], "evidence_ids": [],
                "counterevidence_ids": [], "taint_path_ids": []}
    claim = SimpleNamespace(claim_id="claim-1", statement="The size is not checked.", weakness_cwe="CWE-787",
                            security_predicate="memory_corruption", affected_entities=("function:x", "function:gone"))
    context = SimpleNamespace(
        package_view=lambda _work: SimpleNamespace(document={"source": [
            {"path": "src/a.c", "lines": "10-12", "text": list(EXCERPT.lines), "role": "main", "truncated": False}]}),
        location=lambda entity: {"path": "src/a.c", "start_line": 10, "end_line": 12} if entity == "function:x" else None)

    issue, = issues_from_package(context, object(), [(claim, [(proposal, {}), (proposal, {})])])

    assert issue == ScoringIssue(
        "claim-1", "CWE-787", "The size is not checked.", (IssueLocation("src/a.c", 10, 12),),
        "Consequence: The copy leaves the buffer.\nAttacker controls: the size field\nPrecondition: a connection\n"
        "Input: size: > 64\nExpected result: a crash", (EXCERPT,), "memory_corruption")


def test_threads_that_ask_at_the_same_time_read_the_weakness_catalog_once(tmp_path: Path, monkeypatch) -> None:
    read: list[Path] = []
    second = threading.Event()

    def load(run_root: Path) -> CweReference:
        read.append(run_root)
        if len(read) > 1:
            second.set()
        second.wait(0.3)
        return CweReference("fallback", {})

    monkeypatch.setattr(pre_vetting, "load_cwe_reference", load)
    with ThreadPoolExecutor(8) as pool:
        found = list(pool.map(READ_REFERENCE, [tmp_path] * 8))
    assert read == [tmp_path] and all(item is found[0] for item in found)
