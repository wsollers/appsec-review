"""A restarted club asks its gate the same questions again and pays for none of them twice."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
import json
from pathlib import Path
import shutil
import threading
from types import SimpleNamespace
from typing import Any, Callable

import pytest

from appsec_review.inference import ModelResult, recording
from appsec_review.jobs.job_independent_review_club import job as club_job, manager
from appsec_review.reachability import Function
from appsec_review.reachability.published import PublishedStores
from appsec_review.review import cells
from appsec_review.review.line_owners import Node, ParsedFile
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from tests.reachability.test_reachability_core import build
from tests.unit.job_independent_review_club.test_club_issue_gate import REPO_ROOT, SCORE, _handler, _unit
from tests.unit.job_independent_review_club.test_club_streaming_reanalysis import (
    _build_multi_area_fixture, _claiming_infer, _phase,
)

REACH = "appsec-review/reach-judgment-result/1"
CHALLENGE, REANALYSIS = "embedded_blue_challenge", "reconcile_reanalysis_b1"
FILES = {
    "net": ("net/serve.cpp", "reader", """\
int reader(char *out) {
    return fread(out, 1, 64, 0);
}
int serve(void) {
    char data[64];
    reader(data);
    return start(data);
}
int main() {
    return serve();
}
"""),
    "tool": ("tool/start.cpp", "start", """\
int start(char *arg) {
    return system(arg);
}
"""),
}
FUNCTIONS = [("net/serve.cpp", 1, 3, "reader"), ("net/serve.cpp", 4, 8, "serve"), ("net/serve.cpp", 9, 11, "main"),
             ("tool/start.cpp", 1, 3, "start")]
CALLS = [("main", "serve", "direct_call", "net/serve.cpp", 10), ("serve", "reader", "direct_call", "net/serve.cpp", 6),
         ("serve", "start", "direct_call", "net/serve.cpp", 7)]
NET, TOOL = "area:net runs its argument", "area:tool runs its argument"
OPENS = tuple(f"area:{area} {text}" for area in FILES for text in (             # two claims with one claim id
    "opens the file that its argument names", "opens a file and never closes it"))
OUTCOMES = {NET: "passed", TOOL: "set_aside_by_model", **dict.fromkeys(OPENS, "below_severity")}
# What one review pays for, whether or not it is restarted. An answer that keeps a claim out is asked for twice, and
# the claim that goes on is challenged, replaced by another statement and rated again.
ONCE = Counter({f"rating: {NET}": 2, f"rating: {TOOL}": 1, **{f"rating: {claim}": 2 for claim in OPENS},
                "hand_back: reader": 2, "item: start": 2})


class Sources(AcceptedFunctionSources):
    """The run's own source, with the functions that the syntax job would have found in it."""

    def parsed(self, path: str, *, name: str) -> ParsedFile:
        return ParsedFile({Node("function_definition", first, last, first * 100, last * 100 + 99)
                           for file, first, last, _name in FUNCTIONS if file == path})


@dataclass
class Attempt:
    """The requests of one attempt by recording key, the keys it paid for, and what it decided."""

    asked: dict[str, Any] = field(default_factory=dict)
    paid: list[str] = field(default_factory=list)
    decided: dict[str, str] = field(default_factory=dict)

    def keys(self) -> set[str]:
        """Without the reachability questions: which of them share a request depends on who asks at the same time."""
        return {key for key, request in self.asked.items() if request.schema != REACH}

    def questions(self) -> Counter[str]:
        """Every claim and every reachability question whose answer was paid for."""
        found: Counter[str] = Counter()
        for request in map(self.asked.__getitem__, self.paid):
            if request.schema == SCORE:
                found.update(f"rating: {_text(row['statement'])}" for row in request.task_input["issues"])
            elif request.schema == REACH:
                found.update(f"{row['question']}: {_about(row)}" for row in request.task_input["findings"])
        return found


def _area(request: Any) -> str | None:
    """The area that one of the club's own requests is about."""
    if request.schema in (SCORE, REACH):
        return None
    return (request.task_input["input"].get("area") or {}).get("area_id")


def _text(statement: str) -> str:
    """Without the hash of the request that the claim comes from."""
    return statement.rpartition(" ")[0] if " runs its argument " in statement else statement


def _about(finding: Any) -> str:
    return (finding.get("function") or finding.get("target") or finding["functions"][0])["name"]


def _rate(request: Any) -> ModelResult:
    return ModelResult({"schema": SCORE, "items": [{
        "issue_id": row["issue_id"], "severity": "low" if "opens" in row["statement"] else "high", "ceiling": None,
        "depends_on": None, "reason": "As the source shows.", "lines": [f"{label}:2" for label in row["sources"][:1]],
    } for row in request.task_input["issues"]]}, input_tokens=100, output_tokens=10)


def _reach(request: Any) -> ModelResult:
    """Nothing that is asked about is reached by input."""
    sources = request.task_input["sources"]
    return ModelResult({"schema": REACH, "items": [{
        "lead_id": row["lead_id"], "answer": "no",
        "through": None, "reason": "The line shows it.",
        "evidence": [{"source": row["sources"][0], "line": sources[row["sources"][0]]["first_line"]}],
    } for row in request.task_input["findings"]]}, input_tokens=100, output_tokens=10)


def _club(request: Any, key: str) -> ModelResult:
    """Every area makes three claims. The first one names the request it comes from, so it changes with the challenge."""
    answer = _claiming_infer(request, key=key, question=False)
    claims = answer.proposal["result"].get("propositions")
    if not claims:
        return answer
    area_id = request.task_input["input"]["area"]["area_id"]
    claims += [{**claims[0], "neutral_predicate": text, "security_predicate": "path_traversal", "cwe_id": "CWE-22"}
               for text in OPENS if text.startswith(f"{area_id} ")]
    return replace(answer, raw_response=json.dumps(answer.proposal))


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, attempt: int, last: str,
         kill: Callable[[Any, Attempt], bool] | None = None) -> Attempt:
    """One attempt of the club's job on two areas, with the gate that the job itself opens.

    The area ``last`` starts when the other one is through its gate. ``kill`` names the request that the attempt
    doesn't survive: what is written later is gone, and an answer still on its way counts as not paid.
    """
    run_root = tmp_path / "runs" / "2026-12-29-9130"
    attempt_root = run_root / "jobs" / club_job.JOB_ID / "default" / f"attempt_{attempt:04d}"
    attempt_root.mkdir(parents=True)
    core, scope, _ids = _build_multi_area_fixture(run_root, [(area, *row) for area, row in FILES.items()])
    store = tmp_path / "program.sqlite"
    if not store.exists():
        build(store, CALLS, functions=[
            *(Function(name, name, path, first, last_line, True, False) for path, first, last_line, name in FUNCTIONS),
            *(Function(name, name, has_body=False) for name in ("fread", "system"))])
    monkeypatch.setattr(cells.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(club_job, "published_stores", lambda *_: PublishedStores((store,), ({"build": "server"},)))
    monkeypatch.setattr(club_job, "SYNTAX_JOB", "job_code_graph_index")
    monkeypatch.setattr(club_job, "AcceptedFunctionSources", Sources)
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")

    found, keys, left = Attempt(), {}, set()
    killed, over, turn, lock = threading.Event(), threading.Event(), threading.Event(), threading.Lock()
    monkeypatch.setattr(manager.ClubCoordinationStore, "is_expired", lambda _self: over.is_set())
    decide = manager.ClubManager._issue_decisions

    def decided(self: Any, area: Any, *args: Any, **options: Any) -> Any:
        try:
            return decide(self, area, *args, **options)
        finally:
            turn.set()

    monkeypatch.setattr(manager.ClubManager, "_issue_decisions", decided)

    def files() -> set[Path]:
        return {path for path in (run_root / "data").rglob("*") if path.is_file()}

    def provider(request: Any, *, timeout_seconds: int) -> ModelResult:
        key = keys[id(request)]
        found.paid.append(key)
        if killed.is_set():
            over.wait(10)
        return (_rate(request) if request.schema == SCORE else _reach(request) if request.schema == REACH
                else _club(request, key))

    answered = recording.recorded(provider)

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        key = keys[id(request)] = recording.request_key(request)[0]
        with lock:
            found.asked[key] = request
            now = kill is not None and not killed.is_set() and kill(request, found)
            if now:
                killed.set()
        if now:
            while left != (written := files()) or not left:         # what came in before is still stored
                left.clear()
                left.update(written)
                threading.Event().wait(0.1)
            over.set()
            turn.set()
        elif _area(request) == f"area:{last}":
            turn.wait(30)
        return answered(request, timeout_seconds=timeout_seconds)

    unit = _unit(SimpleNamespace(run_root=run_root, attempt_root=attempt_root, core=core, scope=scope), monkeypatch,
                 reach_questions=True)
    unit.job.config.typed_settings = replace(unit.job.config.typed_settings, teams=2, max_reanalysis_bounces=1)
    with recording.unit_scope(run_root=run_root, job_id=club_job.JOB_ID, repository_root=REPO_ROOT, target_root=None,
                              attempt_id=attempt_root.name, unit_id="club"):
        published = _handler("club.run_teams", infer)(unit)
    if kill is not None:
        assert killed.is_set()
        for path in files() - left:
            path.unlink()
        stored = {path.name[:64] for path in left if recording.RECORDINGS.name in path.parts}
        found.paid[:] = [key for key in found.paid if key in stored]
        return found
    state = json.loads((run_root / published["artifact"]["path"]).read_text(encoding="utf-8"))
    found.decided = {_text(row["neutral_predicate"]): state["issue_decisions"][row["proposition_id"]]["outcome"]
                     for row in state["verifier_propositions"]}
    return found


def test_the_gate_of_a_restarted_club_sends_the_same_requests(tmp_path, monkeypatch) -> None:
    first = _run(tmp_path, monkeypatch, attempt=1, last="net")
    assert (first.questions(), first.decided) == (ONCE, OUTCOMES)

    shutil.rmtree(tmp_path / "runs" / "2026-12-29-9130" / "data" / "shared")   # only the recordings are left
    second = _run(tmp_path, monkeypatch, attempt=2, last="tool")
    assert second.keys() == first.keys()
    assert {second.asked[key].schema for key in second.paid} <= {REACH}
    assert second.decided == OUTCOMES


def _challenge(request: Any, _so_far: Attempt) -> bool:
    return _area(request) is not None and _phase(request) == CHALLENGE


def _rated_again(request: Any, so_far: Attempt) -> bool:
    return request.schema == SCORE and any(_area(row) and _phase(row) == REANALYSIS for row in so_far.asked.values())


def _second_look_at_a_path(request: Any, so_far: Attempt) -> bool:
    return request.schema == REACH and sum(row.schema == REACH for row in so_far.asked.values()) == 2


@pytest.mark.parametrize("kill", [_challenge, _rated_again, _second_look_at_a_path], ids=lambda kill: kill.__name__[1:])
def test_a_club_killed_around_its_gate_pays_for_no_answer_twice(tmp_path, monkeypatch, kill) -> None:
    first = _run(tmp_path, monkeypatch, attempt=1, last="net", kill=kill)
    second = _run(tmp_path, monkeypatch, attempt=2, last="tool")

    before, after = first.questions(), second.questions()
    assert before and after
    assert before + after == ONCE
    assert not set(first.paid) & set(second.paid)
    assert {key for key in first.keys() if first.asked[key].schema != SCORE} <= second.keys()
    assert second.decided == OUTCOMES
