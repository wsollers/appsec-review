"""The rating before vetting: one answer per issue, no failure reads as harmless, and a restart repeats no request."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelTimeout, ProviderError
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.review import pre_vetting
from appsec_review.review.budget import JobBudget
from appsec_review.review.lead_first_check import LeadCheckOutageError
from appsec_review.review.references import CweConsequence, CweEntry, CweReference
from appsec_review.review.pre_vetting import (
    IssueLocation, PreVettingScore, ScoringIssue, SourceExcerpt, issues_from_package, score_issues,
)
from tests.config_support import toml_document

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(ROOT / "docs/schemas/inference-security-review")
RESULT = "appsec-review/pre-vetting-score-result/1"
MAIN, SECOND = "gemini-4-hydrogen", "claude-haiku-5.5"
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
            1, ("Integrity",), ("Execute Unauthorized Code or Commands",)),))}, snapshot_id="cwe", consequences_indexed=True))
    monkeypatch.setattr("appsec_review.review.lead_triage._pause", lambda _execution, _seconds: None)


def _context(tmp_path: Path, settings: Any, infer: Callable[..., ModelResult], attempt: str = "attempt_0001") -> Any:
    return SimpleNamespace(
        run_root=tmp_path, run_id="2026-12-27-0001", attempt_id=attempt, repository_root=ROOT, infer=infer,
        schemas=SCHEMAS, allow_new_calls=True, response_remediation_attempts=1, _abort_event=threading.Event(),
        budget=JobBudget(tmp_path / attempt / "budget", settings.budgets))


def _issue(number: int, **values: Any) -> ScoringIssue:
    return ScoringIssue(f"claim-{number:03d}", **{
        "weakness": "CWE-787", "statement": f"statement {number}", "locations": (IssueLocation("src/a.c", 11, 11),),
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
                items.append({"issue_id": issue["issue_id"], "reason": "It writes outside the buffer.",
                              "severity": "high", "ceiling": None, "depends_on": None,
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


def _network() -> ProviderError:
    return ProviderError("connection failed", retryable=True, code="network")


def test_each_issue_gets_one_rating_and_a_range_keeps_both_ends(tmp_path, settings) -> None:
    ratings = {1: "critical", 2: "low", 3: {"severity": "medium", "ceiling": "high", "depends_on": "who calls it"},
               4: {"severity": "high", "ceiling": "low", "depends_on": "who calls it"}}
    model = _Model(ratings.__getitem__)

    scores = _score(_context(tmp_path, settings, model), settings, (3, 1, 4, 2))

    assert {key: (score.floor, score.ceiling) for key, score in scores.items()} == {
        "claim-001": ("critical", "critical"), "claim-002": ("low", "low"), "claim-003": ("medium", "high"),
        "claim-004": ("low", "high")}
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
            _score(context, settings, numbers, scope)
        assert "attempt_000" not in "".join(json.dumps(r.task_input) + r.cell_id for r in model.requests)
        return sorted(json.dumps([request.cell_id, request.guidance_text, request.task_input], sort_keys=True)
                      for request in model.requests)

    numbers = list(range(45))
    before = requests("attempt_0001", numbers, "package-1")

    assert before == requests("attempt_0002", numbers[::-1], "package-2")
    assert sorted(len(json.loads(text)[2]["issues"]) for text in before) == [5, 5, 20, 20, 20, 20]


@pytest.mark.parametrize("wrong", [None, {"severity": "severe"}, {"reason": "  "}])
def test_an_issue_without_a_valid_answer_is_asked_again_and_then_unscored(wrong, tmp_path, settings) -> None:
    model = _Model(lambda number: wrong if number == 2 else "low")

    scores = _score(_context(tmp_path, settings, model), settings, range(1, 5))

    assert Counter(score.status for score in scores.values()) == {"scored": 3, "unscored": 1}
    assert (scores["claim-002"].floor, scores["claim-002"].ceiling, scores["claim-002"].model) == (None, None, None)
    assert "no valid answer" in scores["claim-002"].reason
    assert sum(_numbers(request) == [2] for request in model.requests) >= 1


def test_one_refused_issue_does_not_cost_its_neighbours_their_rating(tmp_path, settings) -> None:
    model = _Model()
    infer = _failing(model, lambda request: ProviderError("no", retryable=False, code="content_filter")
                     if 3 in _numbers(request) else None)

    scores = _score(_context(tmp_path, settings, infer), settings, range(8))

    assert [key for key, score in scores.items() if score.status == "unscored"] == ["claim-003"]
    assert scores["claim-003"].reason == pre_vetting.CAUSES["refused"]
    assert {score.model for score in scores.values()} == {MAIN, None}


def test_the_second_model_answers_while_the_first_is_gone(tmp_path, settings) -> None:
    model, tried = _Model(), Counter()

    def gone(request: Any) -> Exception | None:
        tried[request.model] += 1
        return _network() if request.model == MAIN else None

    context = _context(tmp_path, settings, _failing(model, gone))
    for package in range(12):
        scores = _score(context, settings, (1, 2), f"package-{package}")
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
        assert _score(context, settings, (1,), f"package-{package}")["claim-001"].status == "scored"

    with pytest.raises(LeadCheckOutageError, match=f"{MAIN}, {SECOND}"):
        _score(context, settings, (1, 2), "package-last")
    assert waits


def test_models_that_only_time_out_stop_the_job_after_a_few_questions(tmp_path, settings) -> None:
    context = _context(tmp_path, settings, _failing(_Model(), lambda _request: ModelTimeout("no reply")))

    assert _score(context, settings, (1,))["claim-001"].reason == pre_vetting.CAUSES["timeout"]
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


def test_issues_hold_what_the_finder_said_once_and_the_places_of_the_claim() -> None:
    proposal = {"mechanism": "The size is\nnot checked.", "trigger": "not stated by the analyst",
                "suspected_consequence": "The copy leaves the buffer.",
                "attacker_entry": {"control": "the size field", "entity_id": None, "preconditions": ["a connection"]},
                "poc_basis": {"preconditions": ["a connection"], "trigger": [{"field": "size", "constraint": "> 64"}],
                              "expected_observation": "a crash"}, "affected_entities": ["function:x"]}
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
