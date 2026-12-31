"""The gate between finding an issue and vetting it: severity first, then reachability, one pass for many callers."""
from __future__ import annotations

import json
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import VettingSettings
from appsec_review.config.inference_review import ReachJudgmentSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.reachability import Function
from appsec_review.reachability.published import PublishedStores
from appsec_review.reachability.store import Gap, Program
from appsec_review.review import issue_gate
from appsec_review.review.issue_gate import (
    KNOWN_EXPLOITED, NO_STORE, NOTHING_PARSED, PAUSES, SILENT_QUESTIONS, STORE_MISSING, SWITCHED_OFF, IssueGate,
    ReachStep, ScoredIssue, reach_totals,
)
from appsec_review.review.issue_stream import (
    LEAD_SCOPE, REACHABILITY_UNKNOWN, SEVERITY_NOT_RATED, Rating, merge_records, read_records,
)
from appsec_review.review.lead_first_check import OUTAGE_LEADS, LeadCheckOutageError, ReachabilityMissingError
from appsec_review.review.line_owners import Node, ParsedFile
from appsec_review.review.obligations import SECRET_CWES
from appsec_review.review.reach_judgment_estimate import FolderSources
from appsec_review.review.reach_judgments import UNPROVED, _Step, judge_reachability, load_reach_judgment_guidance
from appsec_review.review.without_input import WHO_CAN_RUN_IT, WITHOUT_INPUT, WRONG_ANYWAY
from appsec_review.runtime.oom_guard import is_fail_closed_exception
from appsec_review.storage.shared import SharedArtifacts
from tests.reachability.test_reachability_core import build
from tests.unit.review.test_issue_stream import _decision
from tests.unit.review.test_reach_outside_code import (
    NOT_BUILT, PACKAGE, PROFILE, SCHEMAS, SCRIPT_READ, TAGGED, Model, always, source_folder, store as program,
)

ROOT = Path(__file__).parents[3]
#: A review that goes on when reachability can't be decided.
WITHOUT_REACHABILITY = VettingSettings(allow_missing_reachability=True)
HIGH, LOW, UNKNOWN_RATING = Rating("high", "high"), Rating("low", "medium"), Rating()
STORE = PublishedStores((Path("/stores/server.sqlite"),), ({"build": "server"},))
SAME_FUNCTIONS = SimpleNamespace(parsed=lambda path, *, name: ParsedFile({Node("function_definition", 1, 9, 0, 99)}))


class Judge:
    """Decides each place by its file's name: ``reachable.c`` is reachable. Other names stay unknown."""

    STATES = ("reachable", "model_judged", "unknown", "set_aside_by_model", "not_reachable")

    def __init__(self, *summaries: dict) -> None:
        self.asked: list[list[str]] = []
        self.summaries = list(summaries)
        self.hold: threading.Event | None = None
        self.started = threading.Event()

    def __call__(self, stores, items, output: Path, *, free: bool = False) -> dict:
        self.asked.append([f"{item.get('path')}:{item.get('line')}" for item in items])
        self.items = [dict(item) for item in items]
        self.started.set()
        if self.hold is not None:
            assert self.hold.wait(10)
        given = self.summaries.pop(0) if self.summaries else {}
        if isinstance(given, BaseException):
            raise given
        unanswered = given.get("unanswered", {})
        states: Counter[str] = Counter()
        with output.open("w") as stream:
            for item in items:
                name = Path(item.get("path", "")).stem
                state = name if name in self.STATES else "unknown"
                states[state] += 1
                open_ = [{"question": "q", "status": "unanswered"}] if state == "unknown" and unanswered else []
                stream.write(json.dumps({**_decision(state, open=open_), "item": item["item"]}) + "\n")
        summary = {
            "items": len(items), "states": {state: states[state] for state in self.STATES}, "items_in_no_build": 0,
            "items_without_a_function": 0, "outside": {},
            "in_no_build_by_reason": {}, "places_without_a_function": {}, "kept_in_by_reason": {}, "missing_facts": {}, "calls": 1, "reused_answers": 0, "second_looks": 0,
            "second_look_disagreements": 0, "citations_not_found": 0, "noes_not_about_the_path": 0, "tokens": {"input": 10}, "stopped": None,
            "seconds": 0.1, "answers": {"yes": 1} if not unanswered else {"yes": 0}, "unanswered": unanswered, **given}
        return summary


def gate(root: Path, judge=None, *, stores: PublishedStores = STORE, vetting: VettingSettings = VettingSettings(),
         **options) -> IssueGate:
    return IssueGate(root, vetting=vetting, stores=stores, judge=judge, pause=options.pop("pause", _never), **options)


def _never(seconds: float) -> None:
    raise AssertionError(f"waited {seconds} s")


def issue(name: str, *files: str, rating: Rating = HIGH) -> ScoredIssue:
    return ScoredIssue(name, ("CWE-787",), f"{name} writes too far",
                       tuple({"path": f"{file}.c", "start_line": 5} for file in files), rating)


def outcomes(records) -> dict[str, str]:
    return {name: record.outcome for name, record in records.items()}


def test_severity_comes_first_and_only_severe_issues_are_asked_about(tmp_path) -> None:
    judge = Judge()
    records = gate(tmp_path, judge).settle("hunt", "package-1", [
        issue("low", "reachable", rating=LOW), issue("high", "reachable"), issue("dead", "not_reachable"),
        issue("no-path", "set_aside_by_model"), issue("open", "elsewhere"), issue("unrated", "never_asked", rating=UNKNOWN_RATING),
        issue("exploited", "model_judged", rating=Rating(goes_on=True)),
    ])
    assert outcomes(records) == {"low": "below_severity", "high": "passed", "dead": "not_reachable", "no-path": "set_aside_by_model",
                                 "open": "passed", "unrated": "not_scored", "exploited": "passed"}
    assert judge.asked == [["elsewhere.c:5", "model_judged.c:5", "not_reachable.c:5", "reachable.c:5", "set_aside_by_model.c:5"]]


def test_an_issue_is_as_reachable_as_the_best_of_its_places(tmp_path) -> None:
    records = gate(tmp_path, Judge()).settle("hunt", "p", [
        issue("one-good", "not_reachable", "reachable"), issue("one-open", "not_reachable", "elsewhere"),
        issue("by-model", "not_reachable", "set_aside_by_model"), issue("nowhere")])
    assert {name: record.reachability.state for name, record in records.items()} == {
        "one-good": "reachable", "one-open": "unknown", "by-model": "set_aside_by_model", "nowhere": "unknown"}
    assert records["nowhere"].goes_on


@pytest.mark.parametrize(("options", "reason"), [
    ({"judge": None}, NO_STORE),
    ({"judge": Judge(), "stores": PublishedStores(gaps=("reachability: no program store",)),
      "vetting": WITHOUT_REACHABILITY}, NO_STORE),
    ({"judge": Judge(), "vetting": VettingSettings(reachable_only=False)}, SWITCHED_OFF),
], ids=["no-judge", "no-store", "switched-off"])
def test_without_a_reachability_answer_severity_alone_decides(tmp_path, options, reason) -> None:
    records = gate(tmp_path, **options).settle("hunt", "p", [issue("dead", "not_reachable"), issue("low", "x", rating=LOW)])
    assert outcomes(records) == {"dead": "passed", "low": "below_severity"}
    assert records["dead"].reachability.reasons == (reason,)


def test_a_database_without_a_store_lets_nothing_be_ruled_out(tmp_path) -> None:
    stores = PublishedStores(STORE.paths, STORE.rows, ("reachability: no program store for the C++ database b",))
    records = gate(tmp_path, Judge(), stores=stores, vetting=WITHOUT_REACHABILITY).settle("hunt", "p", [
        issue("dead", "not_reachable"), issue("no-path", "set_aside_by_model"), issue("live", "reachable")])
    assert {name: (record.outcome, record.reachability.state, record.reachability.reasons) for name, record in records.items()} == {
        "dead": ("passed", "unknown", (STORE_MISSING,)), "no-path": ("passed", "unknown", (STORE_MISSING,)),
        "live": ("passed", "reachable", ())}


NO_DATABASE = "reachability: the run has no CodeQL result, so no C++ database"
OLD_FORMAT = "reachability: no usable program store (the store has format 1) for the C++ database b"


NOT_PARSED = "the run has no tree-sitter output to check the lines with"


@pytest.mark.parametrize(("stores", "parsed", "missing"), [
    (PublishedStores(gaps=(OLD_FORMAT,)), True, [OLD_FORMAT[14:]]),
    (PublishedStores(STORE.paths, STORE.rows, (OLD_FORMAT,)), True, [OLD_FORMAT[14:]]),
    (STORE, False, [NOT_PARSED]),
    (PublishedStores(gaps=(OLD_FORMAT,)), False, [OLD_FORMAT[14:], NOT_PARSED]),
], ids=["no-store", "one-store-of-two-missing", "nothing-parsed", "both"])
def test_the_review_stops_before_vetting_when_reachability_cannot_be_decided(tmp_path, stores, parsed, missing) -> None:
    judge = Judge()
    shared = gate(tmp_path, judge, stores=stores, parsed=parsed)
    for stopped in (shared.require_reachability, lambda: shared.settle("hunt", "p", [issue("severe", "reachable")])):
        with pytest.raises(ReachabilityMissingError, match="allow_missing_reachability") as raised:
            stopped()
        assert all(reason in str(raised.value) for reason in missing) and is_fail_closed_exception(raised.value)
    assert judge.asked == [] and shared.limits == tuple(
        f"the review stops before its first model call: {reason}" for reason in missing)


@pytest.mark.parametrize(("store_job", "advice"), [
    (True, "do that first. Then run job_program_reachability again;"), (False, "Switch job_program_reachability on and run it;"),
    (None, "Add job_program_reachability to the configuration and run it (docs/operations/job_program_reachability.md);"),
], ids=["on", "off", "no-such-job"])
def test_the_stop_says_what_to_do_in_this_configuration(tmp_path, store_job, advice) -> None:
    def message(name: str, **missing) -> str:
        with pytest.raises(ReachabilityMissingError, match="stopped before its first model call") as raised:
            gate(tmp_path / name, Judge(), store_job=store_job, **missing).require_reachability()
        return str(raised.value)

    text = message("no-store", stores=PublishedStores(gaps=(OLD_FORMAT,)))
    assert advice in text and "python -m" not in text and "job_tree_sitter_ast" not in text
    text = message("not-parsed", parsed=False)
    assert "Run job_tree_sitter_ast again." in text and advice not in text


@pytest.mark.parametrize(("stores", "parsed", "vetting"), [
    (PublishedStores(), False, VettingSettings()),
    (PublishedStores(gaps=(OLD_FORMAT,)), False, WITHOUT_REACHABILITY),
    (PublishedStores(gaps=(OLD_FORMAT,)), False, VettingSettings(reachable_only=False)),
], ids=["no-cpp-code", "allowed", "severity-only"])
def test_a_review_that_needs_no_program_store_goes_on(tmp_path, stores, parsed, vetting) -> None:
    shared = gate(tmp_path, Judge(), stores=stores, parsed=parsed, vetting=vetting)
    shared.require_reachability()
    assert outcomes(shared.settle("hunt", "p", [issue("severe", "x")])) == {"severe": "passed"}


@pytest.mark.parametrize(("stores", "parsed", "limits"), [
    (STORE, True, []),
    (PublishedStores(gaps=(NO_DATABASE,)), True, [f"filters nothing, every issue that is severe enough goes on: {NO_DATABASE[14:]}"]),
    (PublishedStores(gaps=(OLD_FORMAT,)), True, [f"filters nothing, every issue that is severe enough goes on: {OLD_FORMAT[14:]}"]),
    (PublishedStores(), True, ["filters nothing, every issue that is severe enough goes on: the run has no C++ database"]),
    (PublishedStores(STORE.paths, STORE.rows, (OLD_FORMAT,)), False, [
        f"can't set any C++ finding aside: {OLD_FORMAT[14:]}",
        "can't set any C++ finding aside: the run has no tree-sitter output to check the lines with"]),
    (PublishedStores(STORE.paths, STORE.rows, warnings=("reachability: the program store server is incomplete",)), True,
     ["can't decide every C++ finding: the program store server is incomplete"]),
], ids=["complete", "no-database", "old-format", "no-cpp", "one-store-missing-and-not-parsed", "incomplete-store"])
def test_the_summary_says_why_reachability_filters_nothing(tmp_path, stores, parsed, limits) -> None:
    for name, vetting, expected in (("on", WITHOUT_REACHABILITY, limits), ("off", VettingSettings(reachable_only=False), [])):
        root = tmp_path / name
        gate(root, Judge(), stores=stores, parsed=parsed, vetting=vetting).settle("hunt", "p", [issue("low", "x", rating=LOW)])
        summary = merge_records(root, root / "out", vetting=vetting)
        assert summary["reachability_limits"] == [f"reachability {text}" for text in expected]


def test_the_real_core_rules_out_only_what_nothing_calls(tmp_path) -> None:
    store = build(tmp_path / "s.sqlite", [("main", "startup"), ("reader", "parse"), ("dead", "dead2")],
                  gaps=[Gap("source_file_not_compiled", path="absent.cpp")])

    def judge(stores, items, output):
        summary = judge_reachability(stores, items, output, settings=ReachJudgmentSettings(enabled=False), profile=PROFILE,
                                     infer=_no_call, guidance=load_reach_judgment_guidance(ROOT), schemas=None, sources=SAME_FUNCTIONS,
                                     not_reachable_is_proof=True)
        return {**summary, "items_without_a_function": 0, "outside": {}}

    records = gate(tmp_path / "attempt", judge, stores=PublishedStores((store,), ({"build": "server"},))).settle(
        "hunt", "p", [ScoredIssue(name, (), name, ({"path": f"{name}.cpp", "start_line": 3},), HIGH)
                      for name in ("parse", "dead2", "absent", "unseen")])
    assert outcomes(records) == {"parse": "passed", "dead2": "not_reachable", "absent": "file_not_built", "unseen": "passed"}
    totals = reach_totals(tmp_path / "attempt")
    assert totals["states"] == {
        "file_not_built": 1, "file_not_parsed": 0, "model_judged": 0, "not_reachable": 1, "reachable": 1, "set_aside_by_model": 0,
        "unknown": 1}
    assert totals["places_without_a_function"] == {"file_not_built": 1, "path_without_function_or_gap": 1}
    assert [records[name].reachability.place for name in ("parse", "unseen")] == ["", "path_without_function_or_gap"]


@pytest.mark.parametrize("questions", [True, False])
def test_an_issue_in_a_file_that_was_not_parsed_is_held_unless_a_path_to_it_is_proven(tmp_path, questions) -> None:
    """``dead2`` is never called, and ``fork`` is only called through a pointer. No model is asked about either."""
    store = build(tmp_path / "s.sqlite", [("main", "startup"), ("reader", "parse"), ("reader", "fork", "pointer_call"), ("dead", "dead2")],
                  gaps=[Gap("source_file_not_compiled", path="absent.cpp")])
    sources = SimpleNamespace(parsed=lambda path, *, name: SAME_FUNCTIONS.parsed(path, name=name) if path == "other.cpp" else None)

    def judge(stores, items, output):
        summary = judge_reachability(stores, items, output, settings=ReachJudgmentSettings(enabled=questions), profile=PROFILE,
                                     infer=_no_call, guidance=load_reach_judgment_guidance(ROOT), schemas=None, sources=sources,
                                     not_reachable_is_proof=False)
        return {**summary, "items_without_a_function": 0, "outside": {}}

    def settle(name: str, **options):
        return gate(tmp_path / name, judge, stores=PublishedStores((store,), ({"build": "server"},)), **options).settle("hunt", "p", [
            ScoredIssue(name, (), name, ({"path": f"{name}.cpp", "start_line": 3},), HIGH) for name in ("parse", "fork", "dead2", "absent")])

    records = settle("attempt")
    assert outcomes(records) == {"parse": "passed", "fork": "file_not_parsed", "dead2": "file_not_parsed", "absent": "file_not_built"}
    assert records["dead2"].reachability.reasons[0] == "line_check_file_not_parsed" and not records["dead2"].goes_on

    # The review was told to go on without any tree-sitter output: then no file is an exception. That a build has the file or
    # not doesn't depend on tree-sitter, and has a switch of its own.
    records = settle("without", parsed=False, vetting=WITHOUT_REACHABILITY)
    assert outcomes(records) == {"parse": "passed", "fork": "passed", "dead2": "passed", "absent": "file_not_built"}
    assert records["dead2"].reachability.reasons == (NOTHING_PARSED,)


@pytest.mark.parametrize(("allowed", "outcome"), [(False, "file_not_built"), (True, "passed")])
def test_an_issue_in_a_cpp_file_of_no_build_is_held_without_a_question_unless_the_setting_admits_it(tmp_path, allowed, outcome) -> None:
    model = Model(lambda *_: "yes")
    given = Step(tmp_path, model, not_reachable_is_proof=False, allow_files_not_built=allowed)
    records = gate(tmp_path / "attempt", given.step, stores=given.stores).settle("hunt", "p", [scored(NOT_BUILT), scored(SCRIPT_READ)])
    assert outcomes(records) == {"not_built": outcome, "script": "passed"}
    assert (NOT_BUILT["statement"] in model.asked) is allowed and SCRIPT_READ["statement"] in model.asked
    assert records["not_built"].goes_on is allowed and records["not_built"].rating == HIGH

    # A database whose program store is missing may have the file.
    stores = replace(given.stores, gaps=("reachability: no program store for the C++ database b",))
    records = gate(tmp_path / "partial", given.step, stores=stores, vetting=WITHOUT_REACHABILITY).settle("hunt", "p", [scored(NOT_BUILT)])
    assert outcomes(records) == {"not_built": "passed"}


def test_issues_that_the_real_core_holds_do_not_go_on(tmp_path) -> None:
    gap = Gap("callers_not_recorded", function="lone", detail="the database also has a declaration of lone")
    store = build(tmp_path / "s.sqlite", [("main", "startup"), ("reader", "parse"), ("dead", "dead2"), ("lone", "lost")], gaps=[gap])

    def judge(stores, items, output):
        summary = judge_reachability(stores, items, output, settings=ReachJudgmentSettings(enabled=True), profile=PROFILE,
                                     infer=_no_call, guidance=load_reach_judgment_guidance(ROOT), schemas=None, sources=SAME_FUNCTIONS)
        return {**summary, "items_without_a_function": 0, "outside": {}}

    def issues() -> list[ScoredIssue]:
        return [ScoredIssue(name, (), name, tuple({"path": f"{file}.cpp", "start_line": 3} for file in files), HIGH)
                for name, files in {"live": ["parse"], "no-route": ["dead2"], "no-fact": ["lost"], "both": ["dead2", "lost"],
                                    "one-live": ["dead2", "lost", "parse"]}.items()]

    stores = PublishedStores((store,), ({"build": "server"},))
    records = gate(tmp_path / "attempt", judge, stores=stores).settle("hunt", "p", issues())
    assert outcomes(records) == {"live": "passed", "no-route": "no_route_found", "no-fact": "missing_fact",
                                 "both": "missing_fact", "one-live": "passed"}
    assert not records["no-fact"].goes_on and records["no-fact"].reachability.reasons == ("declaration_not_joined",)
    assert reach_totals(tmp_path / "attempt")["missing_facts"] == {"declaration_not_joined": 3}      # places

    # Without the store of another database, there may be a way that nobody has looked at.
    stores = PublishedStores((store,), ({"build": "server"},), ("reachability: no program store for the C++ database b",))
    records = gate(tmp_path / "partial", judge, stores=stores, vetting=WITHOUT_REACHABILITY).settle("hunt", "p", issues())
    assert set(outcomes(records).values()) == {"passed"}


def test_an_issue_that_does_harm_without_input_goes_on_without_a_question_when_only_a_fact_is_missing(tmp_path) -> None:
    gap = Gap("callers_not_recorded", function="lone", detail="the database also has a declaration of lone")
    store = build(tmp_path / "s.sqlite", [("main", "startup"), ("reader", "parse"), ("dead", "dead2"), ("lone", "lost")], gaps=[gap])

    def judge(stores, items, output):
        summary = judge_reachability(stores, items, output, settings=ReachJudgmentSettings(enabled=True), profile=PROFILE,
                                     infer=_no_call, guidance=load_reach_judgment_guidance(ROOT), schemas=None, sources=SAME_FUNCTIONS)
        return {**summary, "items_without_a_function": 0, "outside": {}}

    def issues() -> list[ScoredIssue]:
        return [ScoredIssue(name, ("CWE-295",), name, tuple({"path": f"{file}.cpp", "start_line": 3} for file in files), HIGH)
                for name, files in {"no-route": ["dead2"], "no-fact": ["lost"], "one-live": ["lost", "parse"]}.items()]

    kept = "a named fact is missing, kept for its weakness type"
    stores = PublishedStores((store,), ({"build": "server"},))
    records = gate(tmp_path / "attempt", judge, stores=stores).settle("hunt", "p", issues())
    assert outcomes(records) == {"no-route": "no_route_found", "no-fact": "passed", "one-live": "passed"}
    assert {name: kept in record.marks for name, record in records.items()} == {"no-route": False, "no-fact": True, "one-live": False}

    # With a store missing, that is the reason, not the type.
    stores = replace(stores, gaps=("reachability: no program store for the C++ database b",))
    records = gate(tmp_path / "partial", judge, stores=stores, vetting=WITHOUT_REACHABILITY).settle("hunt", "p", issues())
    assert records["no-fact"].reachability.reasons == (STORE_MISSING,) and kept not in records["no-fact"].marks


def _no_call(*args, **options):
    raise AssertionError("no model is needed")


def test_callers_that_wait_share_the_next_pass_and_known_places_are_not_asked_again(tmp_path) -> None:
    judge = Judge()
    judge.hold = threading.Event()
    shared = gate(tmp_path, judge)
    with ThreadPoolExecutor(21) as pool:
        first = pool.submit(shared.settle, "hunt", "package-0", [issue("a", "reachable")])
        assert judge.started.wait(10)
        rest = [pool.submit(shared.settle, "lead" if n % 2 else "hunt", f"package-{n}",
                            [issue(f"i{n}", "reachable", f"file{n % 5}")]) for n in range(1, 21)]
        while len(shared._waiting) < 20:
            threading.Event().wait(0.01)
        judge.hold.set()
        results = [future.result(10) for future in (first, *rest)]
    assert all(record.goes_on for records in results for record in records.values())
    assert judge.asked == [["reachable.c:5"], [f"file{n}.c:5" for n in range(5) for _ in range(4)] + ["reachable.c:5"] * 20]
    shared.settle("club", "area", [issue("i3", "file3")])
    assert len(judge.asked) == 2
    shared.settle("club", "area", [issue("another statement", "file3")])
    assert judge.asked[2:] == [["file3.c:5"]]


def test_an_error_reaches_every_caller_and_the_gate_goes_on_working(tmp_path) -> None:
    judge = Judge({}, OSError("disk full"))
    judge.hold = threading.Event()
    shared = gate(tmp_path, judge)
    with ThreadPoolExecutor(4) as pool:
        first = pool.submit(shared.settle, "hunt", "p0", [issue("a", "reachable")])
        assert judge.started.wait(10)
        rest = [pool.submit(shared.settle, "hunt", f"p{n}", [issue(f"i{n}", f"file{n}")]) for n in range(1, 4)]
        while len(shared._waiting) < 3:
            threading.Event().wait(0.01)
        judge.hold.set()
        assert first.result(10)["a"].goes_on
        for future in rest:
            with pytest.raises(OSError, match="disk full"):
                future.result(10)
    assert outcomes(shared.settle("hunt", "p1", [issue("i1", "not_reachable")])) == {"i1": "not_reachable"}


GONE = {"unanswered": {"provider_unavailable": 1}}


def test_a_pass_without_any_answer_is_tried_again_after_a_pause(tmp_path) -> None:
    judge, waited, events = Judge(GONE, GONE), [], []
    records = gate(tmp_path, judge, pause=waited.append, record=lambda name, **fields: events.append((name, fields))).settle(
        "hunt", "p", [issue("a", "reachable")])
    assert records["a"].reachability.state == "reachable" and waited == list(PAUSES)
    assert [(name, fields["attempt"], fields["folder"]) for name, fields in events] == [
        ("INFERENCE_REVIEW_REACHABILITY_CHECKED", attempt, "000001") for attempt in (1, 2, 3)]
    # The repeated pass is about the same place: it counts once, its calls and tokens add up.
    totals = reach_totals(tmp_path)
    assert (totals["passes"], totals["items"], totals["calls"], totals["tokens"]) == (1, 1, 3, {"input": 30})


def test_one_question_that_no_model_answers_goes_on_as_unknown_and_is_asked_again_next_time(tmp_path) -> None:
    judge = Judge(GONE, GONE, GONE)
    shared = gate(tmp_path, judge, pause=lambda _seconds: None)
    records = shared.settle("hunt", "p", [issue("a", "elsewhere")])
    assert records["a"].goes_on and records["a"].reachability.state == "unknown"
    shared.settle("hunt", "p2", [issue("a", "elsewhere")])
    assert judge.asked == [["elsewhere.c:5"]] * 4


@pytest.mark.parametrize("summary", [
    {"unanswered": {"provider_unavailable": 2}, "stopped": "provider_unavailable"},
    {"unanswered": {"overloaded": 2}, "stopped": "overloaded"},
    {"unanswered": {"rate_limit": 2}, "stopped": "rate_limit", "answers": {"yes": 500}},
    {"unanswered": {"provider_unavailable": OUTAGE_LEADS}, "answers": {"yes": OUTAGE_LEADS - 1}},
    {"unanswered": {"provider_unavailable": SILENT_QUESTIONS + 1}},
], ids=["stopped", "overloaded", "rate-limit-without-end", "most-without-answer", "silent"])
def test_an_outage_stops_the_job_instead_of_sending_everything_on(tmp_path, summary) -> None:
    shared = gate(tmp_path, Judge(summary, summary, summary), pause=lambda _seconds: None)
    with pytest.raises(LeadCheckOutageError, match="no model could be reached") as raised:
        shared.settle("hunt", "p", [issue("a", "elsewhere")])
    assert is_fail_closed_exception(raised.value)
    assert not list((tmp_path / "issue-gate" / "rows").glob("*/*.jsonl"))


def test_single_silent_questions_in_a_row_are_an_outage_too(tmp_path) -> None:
    shared = gate(tmp_path, Judge(*[GONE] * 99), pause=lambda _seconds: None)
    for number in range(SILENT_QUESTIONS):
        shared.settle("hunt", f"p{number}", [issue("a", f"file{number}")])
    with pytest.raises(LeadCheckOutageError):
        shared.settle("hunt", "p", [issue("a", "one-more")])


@pytest.mark.parametrize("cause", ["rate_limit", "refused", "invalid_output", "budget", "stopped"])
def test_refusals_and_rate_limits_that_pass_are_no_outage(tmp_path, cause) -> None:
    summary = {"unanswered": {cause: 500}, "stopped": cause if cause in ("budget", "stopped") else None}
    records = gate(tmp_path, Judge(summary)).settle("hunt", "p", [issue("a", "elsewhere")])
    assert records["a"].goes_on and records["a"].reachability.state == "unknown"


def test_a_repeated_package_replaces_its_records_and_leads_have_a_scope_of_their_own(tmp_path) -> None:
    attempt = tmp_path / "attempt"
    shared = gate(attempt, Judge())
    shared.settle("hunt", "p", [issue("first-try", "reachable"), issue("both", "reachable")])
    shared.settle("hunt", "p", [issue("both", "not_reachable")])
    shared.settle("lead", "", [ScoredIssue("lead-1", (), "codeql: x", ({"path": "not_reachable.c", "start_line": 5},), HIGH,
                                           tools=("codeql",))], scope=LEAD_SCOPE)
    summary = merge_records(attempt, tmp_path / "out", vetting=VettingSettings())
    assert summary is not None
    assert {(record.issue_id, record.outcome, record.is_lead) for record in read_records(tmp_path / "out" / "records.jsonl")} == {
        ("both", "not_reachable", False), ("lead-1", "not_reachable", True)}


def test_an_issue_is_asked_about_with_what_it_says_at_each_of_its_places(tmp_path) -> None:
    judge = Judge()
    facts = {"rule": "CVE-2025-1", "family": "dependency_advisory", "package": "url-parts", "advisory": {"advisory_text": "x"}}
    gate(tmp_path, judge).settle("hunt", "p", [
        ScoredIssue("a", (), "first", ({"path": "b.c", "start_line": 7, "end_line": 9}, {"path": "a.c", "start_line": 2},
                                       {"path": "a.c", "start_line": 2, "label": "again"}), HIGH, facts=facts),
        ScoredIssue("b", (), "second", ({"path": "a.c", "start_line": 2},), HIGH),
        ScoredIssue("c", (), "no line", ({"path": "d.c"}, {"path": "d.c", "start_line": None}), HIGH),
        ScoredIssue("d", (), "no place", (), HIGH)])
    asked = [{key: value for key, value in item.items() if key != "item"} for item in judge.items]
    assert asked[0] == {"statement": "no place"}
    assert sorted(asked[1:3], key=str) == sorted([{"path": "a.c", "line": 2, "statement": "first", **facts},
                                                  {"path": "a.c", "line": 2, "statement": "second"}], key=str)
    assert asked[3:] == [{"path": "b.c", "line": 7, "statement": "first", **facts}, {"path": "d.c", "statement": "no line"}]
    assert len({item["item"] for item in judge.items}) == 5


def test_two_gates_of_one_attempt_never_share_a_folder(tmp_path) -> None:
    for lane, judge in (("hunt", Judge()), ("club", Judge())):
        gate(tmp_path, judge).settle(lane, "p", [issue("a", "reachable")])
    assert reach_totals(tmp_path)["passes"] == 2


# -- both steps with the review's settings ----------------------------------------------------------------------------
class Step:
    """A ``ReachStep`` over the source and the program of the outside-code tests, with everything it was given."""

    def __init__(self, tmp_path: Path, infer, *, attempt: int = 1, **options) -> None:
        self.opened, self.closed, self.pinned = 0, 0, []
        self.folder = source_folder(tmp_path)
        run = tmp_path / "run"
        run.mkdir(exist_ok=True)
        self.step = ReachStep(
            settings=SimpleNamespace(
                reach_judgments=ReachJudgmentSettings(enabled=True), models={"first_check": PROFILE},
                retry=SimpleNamespace(max_attempts=1, backoff_seconds=(), retry_on_timeout=False, retry_on_provider_error=False)),
            infer=infer, repository_root=ROOT, schemas=SCHEMAS, slots=lambda _live, _waiting: 1,
            shared=SharedArtifacts(run, tmp_path / "attempt", {
                "run_id": "2026-12-27-0001", "job_id": "job_inference_security_review", "attempt_id": f"attempt_{attempt:04d}"}),
            cache=tmp_path / "sweeps", open_sources=self.open, pin=self.pinned.append,
            **{"not_reachable_is_proof": True, **options})
        self.stores = PublishedStores((program(tmp_path),), ({"build": "server"},))

    def open(self):
        self.opened += 1
        return FolderSources(self.folder), self.close

    def close(self) -> None:
        self.closed += 1


def scored(row: dict) -> ScoredIssue:
    """An issue of the outside-code tests as the gate gets it."""
    facts = {name: row[name] for name in ("rule", "family", "package", "advisory") if name in row}
    return ScoredIssue(row["item"], (), row["statement"], ({"path": row["path"], "start_line": row["line"]},), HIGH, facts=facts)


def test_what_is_in_no_function_is_decided_by_the_issue_itself(tmp_path) -> None:
    model = Model(lambda finding, _look: "no" if "opened" in finding["issue"]["statement"] else "yes")
    given = Step(tmp_path, model)
    shared = gate(tmp_path / "attempt", given.step, stores=given.stores, close=given.step.close)
    records = shared.settle("hunt", "p", [
        scored(TAGGED), scored(SCRIPT_READ), scored({**SCRIPT_READ, "item": "other", "statement": "Code of a stranger runs."}),
        scored(PACKAGE), ScoredIssue("nowhere", (), "somewhere", (), HIGH)])
    assert {name: (record.outcome, record.reachability.state, record.reachability.basis) for name, record in records.items()} == {
        "tagged": ("passed", "reachable", "movable_reference"), "script": ("set_aside_by_model", "set_aside_by_model", ""),
        "other": ("passed", "model_judged", "model_judged"), "package": ("passed", "model_judged", "model_judged"),
        "nowhere": ("passed", "unknown", "")}
    assert model.shown["url-parts 0.2.0: overflow"]["package"] == "url-parts"
    assert (given.opened, len(given.pinned)) == (1, 2)
    totals = reach_totals(tmp_path / "attempt")
    assert (totals["items"], totals["items_without_a_function"], totals["calls"]) == (5, 5, len(model.requests))
    assert totals["outside"] == {"dependency:model_judged": 1, "program:model_judged": 1, "program:set_aside_by_model": 1,
                                 "no_place:unknown": 1, "workflow:reachable": 1}
    shared.close()
    assert given.closed == 1


def test_the_passes_of_a_gate_verify_the_store_once(tmp_path, monkeypatch) -> None:
    verified, verify = [], Program.verify
    monkeypatch.setattr(Program, "verify", lambda program: (verified.append(program.path), verify(program))[1])
    given = Step(tmp_path, Model(lambda *_: "yes"))
    shared = gate(tmp_path / "attempt", given.step, stores=given.stores)
    for name in ("one", "two"):
        shared.settle("hunt", name, [scored({**SCRIPT_READ, "item": name, "statement": name})])
    assert reach_totals(tmp_path / "attempt")["passes"] == 2
    assert verified == list(given.stores.paths)


class Attempts:
    """Attempts of one run to settle two issues behind one reader, and one in a script: both steps have to ask."""

    def __init__(self, tmp_path: Path) -> None:
        names = ("main", "reader", "left", "right")
        self.root = tmp_path
        source_folder(tmp_path, {
            "src/use.cpp": "int use(char *arg)\n{\n\treturn 0;\n}\n",
            **{f"src/{name}.cpp": f"int {name}(char *arg)\n{{\n\treturn use(arg);\n}}\n" for name in names}})
        self.store = build(tmp_path / "calls.sqlite", [("main", "reader"), ("main", "left"), ("main", "right")],
                           functions=[Function(name, name, f"src/{name}.cpp", 1, 4) for name in (*names, "use")])
        self.issues = [*(ScoredIssue(name, (), name, ({"path": f"src/{name}.cpp", "start_line": 3},), HIGH)
                         for name in names[2:]), scored(SCRIPT_READ)]
        self.requests: list[int] = []           # per attempt

    def __call__(self, passes: list[list[ScoredIssue]], **options) -> tuple[dict[str, str], list[str]]:
        """The outcomes of the next attempt, and the questions it paid for."""
        asked: list[str] = []
        self.requests.append(0)
        number = len(self.requests)

        def answer(request, *, timeout_seconds):
            self.requests[-1] += 1
            items = []
            for finding in request.task_input["findings"]:
                asked.append(json.dumps({key: value for key, value in finding.items() if key not in ("lead_id", "sources")}))
                source = finding["sources"][0]
                items.append({"lead_id": finding["lead_id"], "answer": "yes" if '"right"' in asked[-1] else "no",
                              "through": "fixed_values" if "through_of_a_no" in request.task_input["answer"] else None,
                              "reason": "The line shows it.",
                              "evidence": [{"source": source, "line": request.task_input["sources"][source]["first_line"]}]})
            return ModelResult({"schema": "appsec-review/reach-judgment-result/1", "items": items}, input_tokens=100, output_tokens=10)

        given = Step(self.root, answer, attempt=number)
        shared = gate(self.root / f"attempt-{number}", given.step, stores=PublishedStores((self.store,), given.stores.rows))
        return {name: outcome for group in passes
                for name, outcome in outcomes(shared.settle("club", "p", group, **options)).items()}, asked


@pytest.mark.parametrize("together_first", [True, False], ids=["together_first", "apart_first"])
def test_a_restart_pays_for_no_question_again_when_other_issues_share_its_passes(tmp_path, together_first) -> None:
    """Who waits at the same moment depends on timing. Paid answers are kept by question, not by pass."""
    attempt = Attempts(tmp_path)
    ways = [[attempt.issues], [[one] for one in reversed(attempt.issues)]]
    first, paid = attempt(ways[0 if together_first else 1])
    second, again = attempt(ways[1 if together_first else 0])
    assert first == second == {"left": "set_aside_by_model", "right": "passed", "script": "set_aside_by_model"}
    assert set(Counter(paid).values()) == {1, 2} and not again                  # what keeps an issue out is asked twice


@pytest.mark.parametrize("sent", [0, 1, 2, 3])
def test_once_the_caller_has_to_stop_no_question_begins_and_the_next_attempt_goes_on_from_there(tmp_path, sent) -> None:
    attempt = Attempts(tmp_path)
    decided = {"left": "set_aside_by_model", "right": "passed", "script": "set_aside_by_model"}
    stopped, paid = attempt([attempt.issues], stop=lambda: attempt.requests[-1] >= sent)
    assert attempt.requests == [sent] and stopped["right"] == "passed"
    assert all(outcome in ("passed", decided[name]) for name, outcome in stopped.items())       # nothing is held for it
    assert sent or set(stopped.values()) == {"passed"}

    finished, rest = attempt([attempt.issues])
    assert finished == decided and rest and set(Counter(paid + rest).values()) == {1, 2}
    assert attempt([attempt.issues], stop=lambda: True) == (decided, [])        # what is stored counts after the end, too


class StopJudge(Judge):
    """Notes for each pass whether it has to stop, ``None`` if it was given no way to know."""

    def __init__(self) -> None:
        super().__init__()
        self.stops: list[bool | None] = []

    def __call__(self, stores, items, output, stop=None):
        self.stops.append(stop() if stop is not None else None)
        return super().__call__(stores, items, output)


@pytest.mark.parametrize(("says", "stops"), [
    ((True, True), True), ((True, False), False), ((True, None), None), ((None, None), None)])
def test_a_pass_stops_only_if_everyone_who_waits_for_it_has_to(tmp_path, says, stops) -> None:
    judge = StopJudge()
    judge.hold = threading.Event()
    shared = gate(tmp_path, judge)
    with ThreadPoolExecutor(3) as pool:
        first = pool.submit(shared.settle, "club", "area-0", [issue("a", "reachable")])
        assert judge.started.wait(10)
        rest = [pool.submit(shared.settle, "club", f"area-{n}", [issue(f"i{n}", f"file{n}")],
                            stop=None if said is None else lambda said=said: said) for n, said in enumerate(says, start=1)]
        while len(shared._waiting) < 2 and not any(future.done() for future in rest):
            threading.Event().wait(0.01)
        judge.hold.set()
        assert all(record.goes_on for future in (first, *rest) for record in future.result(10).values())
    assert judge.stops == [None, stops]


def test_a_pass_that_nobody_answers_is_not_tried_again_after_the_end(tmp_path) -> None:
    ended = threading.Event()

    class LastJudge(StopJudge):
        def __call__(self, stores, items, output, stop=None):
            ended.set()
            return super().__call__(stores, items, output, stop)

    judge = LastJudge()
    judge.summaries = [GONE]
    records = gate(tmp_path, judge).settle("club", "area", [issue("a", "elsewhere")], stop=ended.is_set)      # no pause
    assert records["a"].goes_on and len(judge.asked) == 1


def test_a_missing_cpp_program_keeps_what_calls_decide_but_not_scripts(tmp_path) -> None:
    given = Step(tmp_path, always("no"), calls_settle=False)
    stores = replace(given.stores, gaps=("reachability: no program store for the C++ database b",))
    records = gate(tmp_path / "attempt", given.step, stores=stores, vetting=WITHOUT_REACHABILITY).settle(
        "hunt", "p", [scored(SCRIPT_READ), scored(NOT_BUILT)])
    assert outcomes(records) == {"script": "set_aside_by_model", "not_built": "passed"}
    assert records["not_built"].reachability.reasons == (STORE_MISSING,)


def test_an_outage_in_the_second_step_stops_the_job_too(tmp_path) -> None:
    def gone(request, *, timeout_seconds):
        raise ProviderError("the provider is gone", code="provider_unavailable")

    given = Step(tmp_path, gone)
    with pytest.raises(LeadCheckOutageError):
        gate(tmp_path / "attempt", given.step, stores=given.stores, pause=lambda _seconds: None).settle("hunt", "p", [
            scored({**SCRIPT_READ, "item": f"s{n}", "statement": f"Path {n} is opened."}) for n in range(SILENT_QUESTIONS + 1)])


@pytest.mark.parametrize(("weakness", "facts"), [
    *((weakness, {}) for weakness in sorted(SECRET_CWES)), ("CWE-200", {"family": "secret"})])
def test_a_secret_is_not_asked_about_and_goes_on(tmp_path, weakness, facts) -> None:
    """A credential that lies open is exposed to whoever has the source or the data: no input has to reach it."""
    assert SECRET_CWES >= {"CWE-256", "CWE-312", "CWE-522"} and SECRET_CWES <= WITHOUT_INPUT.keys()
    secret = replace(issue("key", "not_reachable"), weaknesses=(weakness,), facts=facts)
    records = gate(tmp_path, judge := Judge()).settle("lead", "", [secret, issue("dead", "not_reachable")], scope=LEAD_SCOPE)
    assert outcomes(records) == {"key": "passed", "dead": "not_reachable"} and len(judge.asked[0]) == 1
    assert records["key"].reachability.state == "unknown" and records["key"].reachability.reasons


@pytest.mark.parametrize("held", ["file_not_built", "not_scored"])
@pytest.mark.parametrize("kind", [
    {"known_exploited": True}, {"weaknesses": ("CWE-798",)}, {"weaknesses": (), "facts": {"family": "secret"}},
], ids=["exploited", "password", "secret-scanner"])
def test_an_exploited_issue_and_an_open_password_wait_for_neither_a_rating_nor_a_build(tmp_path, kind, held) -> None:
    given = Step(tmp_path, model := always("yes"), not_reachable_is_proof=False)
    row = scored(NOT_BUILT) if held == "file_not_built" else replace(scored(SCRIPT_READ), rating=Rating(cause="refused"))
    records = gate(tmp_path / "attempt", given.step, stores=given.stores).settle(
        "hunt", "p", [replace(row, issue_id="ordinary"), replace(row, issue_id="kept", **kind)])
    assert outcomes(records) == {"ordinary": held, "kept": "passed"}
    if held == "not_scored":
        assert records["kept"].marks[0] == SEVERITY_NOT_RATED and records["kept"].rating.cause == "refused"
    else:
        assert records["kept"].marks == (REACHABILITY_UNKNOWN,) and model.asked == []
        assert records["kept"].reachability.reasons == (
            (KNOWN_EXPLOITED, "source_file_not_compiled") if "known_exploited" in kind else ("not_about_input",))


def test_a_weakness_that_needs_no_input_goes_on_and_both_steps_count_it(tmp_path) -> None:
    given = Step(tmp_path, always("no"))
    rows = [replace(scored({**SCRIPT_READ, "item": name}), weaknesses=(weakness,)) for name, weakness in (
        ("read", "CWE-22"), ("tls", "CWE-295"), ("admin", "CWE-749"))]
    main = ({"path": "src/main.cpp", "start_line": 5},)
    records = gate(tmp_path / "attempt", given.step, stores=given.stores).settle("hunt", "p", [
        *rows, *(replace(row, issue_id=f"{row.issue_id} in C++", locations=main) for row in rows[1:])])
    assert {name: record.reachability.reasons[:1] for name, record in records.items() if name != "read"} == {
        "tls": (WRONG_ANYWAY,), "tls in C++": (WRONG_ANYWAY,), "admin": (WHO_CAN_RUN_IT,), "admin in C++": (WHO_CAN_RUN_IT,)}
    assert outcomes(records)["read"] == "set_aside_by_model"
    assert reach_totals(tmp_path / "attempt")["kept_in_by_reason"] == {WRONG_ANYWAY: 2, WHO_CAN_RUN_IT: 2}


def test_an_issue_that_is_ruled_out_without_proof_goes_on_and_the_review_too(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(_Step, "_proof", lambda *_: {})
    given, events = Step(tmp_path, always("no")), []
    shared = gate(tmp_path / "attempt", given.step, stores=given.stores, record=lambda _name, **fields: events.append(fields))
    records = shared.settle("hunt", "p", [scored(SCRIPT_READ), scored(TAGGED)])
    assert outcomes(records) == {"script": "passed", "tagged": "passed"}
    assert (records["script"].reachability.state, records["script"].reachability.reasons) == ("unknown", (UNPROVED,))
    event, = events
    assert event["kept_in_by_reason"] == reach_totals(tmp_path / "attempt")["kept_in_by_reason"] == {UNPROVED: 1}
    assert event["states"] == {"reachable": 1, "model_judged": 0, "unknown": 1, "file_not_parsed": 0, "file_not_built": 0,
                               "set_aside_by_model": 0, "not_reachable": 0}


def test_the_callers_that_the_program_stores_know_are_read_once_and_unknown_without_a_store(tmp_path, monkeypatch):
    made = []

    class Callers:
        def __init__(self, paths, gaps):
            made.append((tuple(paths), tuple(gaps)))

        look_up = staticmethod(lambda *function: function)
        callees = staticmethod(lambda *function: ("callees", *function))
        close = staticmethod(lambda: made.append("closed"))

    monkeypatch.setattr(issue_gate, "ProgramCallers", Callers)
    asked = gate(tmp_path / "a")
    assert [asked.known_callers("a.cpp", 1, 9, name) for name in ("f", "g")] == [
        ("a.cpp", 1, 9, "f"), ("a.cpp", 1, 9, "g")]
    assert asked.known_callees("a.cpp", 1, 9, "f") == ("callees", "a.cpp", 1, 9, "f")
    asked.close()
    assert made == [(STORE.paths, STORE.gaps), "closed"]
    without = gate(tmp_path / "b", stores=PublishedStores(gaps=("reachability: no program store",)),
                   vetting=VettingSettings(allow_missing_reachability=True))
    assert without.known_callers("a.cpp", 1, 9, "f") is None and without.known_callees("a.cpp", 1, 9, "f") is None
    assert len(made) == 2
