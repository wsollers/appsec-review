"""The filtered issue stream: which issues go on, how they are counted and what the later stages read."""
from __future__ import annotations

import itertools
import json
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import replace
from multiprocessing import get_context
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import VettingSettings, parse_vetting
from appsec_review.config.vetting import SEVERITY_LEVELS
from appsec_review.review.issue_stream import (
    KEPT_FOR_TYPE, KEPT_WITHOUT_FACT, LEAD_SCOPE, REACHABILITY_STATES, REACHABILITY_UNKNOWN, REACHABLE_BY_MODEL, SEVERITY_NOT_RATED,
    IssueGateWriter, IssueRecord, Outcome, Rating, Reachability, filtered_by_id, filtered_issues, frozen_vetting, gate_decisions,
    gate_records, merge_records, set_aside_issues, start_records, stream_totals, vetted_issues,
)
from appsec_review.review.issue_scores import SCORED, UNSCORED, PreVettingScore, in_scope
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from tests.issue_stream_support import (
    EXPLOITED, FILE_NOT_BUILT, FILE_NOT_PARSED, HIGH_AND_ABOVE, KEPT, MISSING_FACT, MODEL_JUDGED, NO_PATH_BY_MODEL, NO_ROUTE_FOUND,
    NOT_REACHABLE, REACHABLE, UNKNOWN, USUALLY_CRITICAL, AcceptedReview, claim_id, gate_record, lead_id, lead_record, rows,
)

LOW, MEDIUM_TO_HIGH, UNRATED = Rating("low", "medium"), Rating("medium", "high"), Rating("serious", None)
#: A fact is missing on every route, but its weakness type does harm without any input.
WITHOUT_FACT = Reachability("unknown", reasons=("missing_fact_kept_for_type", "wrong_whatever_the_input_is"))


@pytest.mark.parametrize(("rating", "reachability", "outcome", "marks"), [
    (Rating("high", "high"), REACHABLE, "passed", ()),
    (MEDIUM_TO_HIGH, REACHABLE, "passed", ()),
    (LOW, REACHABLE, "below_severity", ()),
    (UNRATED, REACHABLE, "not_scored", (SEVERITY_NOT_RATED,)),
    (EXPLOITED, REACHABLE, "passed", (SEVERITY_NOT_RATED,)),
    (Rating("high"), NOT_REACHABLE, "not_reachable", ()),
    (UNRATED, NOT_REACHABLE, "not_scored", (SEVERITY_NOT_RATED,)),
    (EXPLOITED, NOT_REACHABLE, "not_reachable", (SEVERITY_NOT_RATED,)),
    (Rating("high"), NO_PATH_BY_MODEL, "set_aside_by_model", ()),
    (Rating("high"), MODEL_JUDGED, "passed", (REACHABLE_BY_MODEL,)),
    (Rating("high"), UNKNOWN, "passed", (REACHABILITY_UNKNOWN,)),
    (KEPT, REACHABLE, "passed", (KEPT_FOR_TYPE,)),
    (KEPT, UNKNOWN, "passed", (KEPT_FOR_TYPE, REACHABILITY_UNKNOWN)),
    (KEPT, NOT_REACHABLE, "not_reachable", (KEPT_FOR_TYPE,)),
    (Rating("medium", "high", critical_type="CWE-787", goes_on=True), REACHABLE, "passed", ()),
    (USUALLY_CRITICAL, REACHABLE, "below_severity", ()),
    (EXPLOITED, None, "passed", (SEVERITY_NOT_RATED, REACHABILITY_UNKNOWN)),
    (Rating("high"), WITHOUT_FACT, "passed", (REACHABILITY_UNKNOWN, KEPT_WITHOUT_FACT)),
])
def test_the_rule(rating, reachability, outcome, marks) -> None:
    record = gate_record("a", rating=rating, reachability=reachability)
    assert (record.outcome, record.marks) == (outcome, marks)


def test_a_rating_says_of_every_score_what_the_scorer_says() -> None:
    levels = (None, "info", "low", "medium", "high", "critical")
    settings = [VettingSettings(severities=chosen) for chosen in (("critical",), ("critical", "high"), levels[:0:-1])]
    kept = 0
    for status, floor, ceiling, critical_type, goes_on in itertools.product(
            (SCORED, UNSCORED), levels, levels, (None, "CWE-787"), (False, True)):
        score = PreVettingScore("a", status, floor, ceiling, None, "why", ("src/a.c:3",), cause="no_answer",
                                critical_type=critical_type, goes_on=goes_on)
        rating = Rating.from_score(score)
        assert (rating.reason, rating.lines, rating.cause, rating.model) == ("why", ("src/a.c:3",), "no_answer", "")
        assert status == SCORED or (rating.floor, rating.ceiling, rating.critical_type) == (None, None, None)
        for vetting in settings:
            record = gate_record("a", rating=rating, vetting=vetting)
            assert rating.reaches(vetting) is in_scope(score, vetting)
            waits = vetting.rates and not goes_on and (status == UNSCORED or floor is ceiling is None)
            assert record.outcome == ("not_scored" if waits else "passed" if rating.reaches(vetting) else "below_severity")
            by_range = status == UNSCORED or vetting.admits(floor, ceiling)
            for_type = goes_on and critical_type is not None and not by_range
            assert (KEPT_FOR_TYPE in record.marks) is (for_type and status == SCORED)
            kept += for_type
    assert kept


def test_a_row_from_before_the_rule_for_weakness_types_can_be_read() -> None:
    row = gate_record("a", rating=LOW).view()
    for name in ("critical_type", "goes_on", "cause", "reported"):
        del row["rating"][name]
    assert IssueRecord.from_view(row) == gate_record("a", rating=LOW)


def _core_build(name: str, result: str, **changes) -> dict:
    """One entry of ``builds``, as the reachability core writes it."""
    return {"build": name, "program_sha256": f"sha-{name}", "result": result, "basis": None, "reasons": [],
            "function": None, "matched": {"reachable": 0, "unknown": 0, "not_reachable": 0}, "root": None, "path": None,
            "possible_edges": 0, "assumed_returns": 0, **changes}


def _core_answer(result: str, *builds: dict, **changes) -> dict:
    return {"schema": "appsec-review/reachability-answer/1", "core_version": "reachability-core/1", "item": "a",
            "result": result, "basis": None, "reasons": [], "reachable_in": [], "meaning": "", "builds": list(builds),
            **changes}


ROOT = {"kind": "untrusted_input", "basis": "call_path", "source": "network", "detail": "recv", "path": "net/io.cpp",
        "line": 12}
STEP = {"path": "net/parse.cpp", "line": 40, "name": "parse", "edge": "direct_call", "certain": True, "judged": None,
        "via": None, "call_path": "net/io.cpp", "call_line": 15}


def _decision(state: str, *builds: dict, **changes) -> dict:
    result = {"no_route_found": "not_reachable", "reachable": "reachable", "not_reachable": "not_reachable"}.get(
        state, "unknown")
    return {"schema": "appsec-review/reachability-decision/1", "item": "a", "state": state,
            "decision": {"not_reachable": "set_aside", "set_aside_by_model": "set_aside", "no_route_found": "held",
                         "missing_fact": "held", "file_not_built": "held", "file_not_parsed": "held"}.get(state, "goes_on"),
            "basis": None, "reasons": [], "judgments": [], "open": [],
            "answer": _core_answer(result, *(builds or [_core_build("server", result)])), **changes}


@pytest.mark.parametrize(("state", "outcome", "marks"), [
    ("reachable", "passed", ()),
    ("model_judged", "passed", (REACHABLE_BY_MODEL,)),
    ("unknown", "passed", (REACHABILITY_UNKNOWN,)),
    ("set_aside_by_model", "set_aside_by_model", ()),
    ("not_reachable", "not_reachable", ()),
    ("no_route_found", "no_route_found", ()),
    ("missing_fact", "missing_fact", ()),
    ("file_not_built", "file_not_built", ()),
    ("file_not_parsed", "file_not_parsed", ()),
])
def test_every_state_of_a_decision_row(state, outcome, marks) -> None:
    open_question = {"question": "question-2", "status": "disagreement"}
    reached = Reachability.from_decision(_decision(state, judgments=["question-1"], open=[open_question]))
    assert (reached.state, reached.judgments, reached.open) == (state, ("question-1",), (open_question,))
    record = gate_record("a", reachability=reached)
    assert (record.outcome, record.marks) == (outcome, marks)
    assert IssueRecord.from_view(json.loads(json.dumps(record.view()))) == record


@pytest.mark.parametrize(("row", "reason"), [
    (None, "no_decision"),
    ({}, "decision_unreadable"),
    (_decision("not_reachable", schema="appsec-review/reachability-decision/2"), "decision_unreadable"),
    ({**_decision("not_reachable"), "state": "surely_not"}, "decision_unreadable"),
    (_decision("not_reachable", decision="goes_on"), "decision_unreadable"),
    (_decision("reachable", decision="set_aside"), "decision_unreadable"),
    (_decision("no_route_found", decision="set_aside"), "decision_unreadable"),
    (_decision("not_reachable", answer=None), "decision_unreadable"),
])
def test_a_row_that_is_missing_or_cannot_be_read_stops_nothing(row, reason) -> None:
    record = gate_record("a", reachability=Reachability.from_decision(row))
    assert (record.outcome, record.marks) == ("passed", (REACHABILITY_UNKNOWN,))
    assert record.reachability is not None and record.reachability.reasons == (reason,)


def test_the_record_keeps_the_path_of_the_build_that_decided() -> None:
    record = Reachability.from_decision(_decision("reachable", basis="call_path", answer=_core_answer(
        "reachable", _core_build("client", "unknown", path=[{"key": "k9", **STEP, "name": "other"}]),
        _core_build("server", "reachable", basis="call_path", path=[{"key": "k3", **STEP}], root=ROOT),
        basis="call_path", reachable_in=["server"])))
    assert (record.state, record.basis, record.reachable_in, record.build) == (
        "reachable", "call_path", ("server",), "server")
    assert (record.path, record.root, record.program_sha256) == ((STEP,), ROOT, ("sha-client", "sha-server"))


def test_a_judged_decision_keeps_the_best_path_of_all_builds() -> None:
    record = Reachability.from_decision(_decision(
        "model_judged", _core_build("a", "unknown", reasons=["unresolved_calls"]),
        _core_build("b", "unknown", path=[STEP] * 2, root=ROOT, possible_edges=3, assumed_returns=3),
        _core_build("c", "unknown", path=[STEP], root=ROOT, possible_edges=1, assumed_returns=1),
        basis="model_judged"))
    assert (record.build, len(record.path), record.possible_edges, record.assumed_returns) == ("c", 1, 1, 1)
    assert record.basis == "model_judged"


def test_a_decision_without_a_path() -> None:
    record = Reachability.from_decision(_decision("not_reachable"))
    assert (record.path, record.root, record.basis) == ((), None, "")


def _merge(tmp_path: Path, *records: IssueRecord) -> tuple[dict, list[dict]]:
    for record in records:
        IssueGateWriter(tmp_path, record.lane).add(record)
    summary = merge_records(tmp_path, tmp_path / "out", vetting=HIGH_AND_ABOVE)
    assert summary is not None and summary == json.loads((tmp_path / "out/summary.json").read_text())
    return summary, rows(tmp_path / "out/records.jsonl")


def test_an_issue_goes_on_if_one_of_its_proposals_does(tmp_path) -> None:
    summary, [row] = _merge(
        tmp_path, gate_record("a", rating=LOW), gate_record("a", package_id="package-2", rating=UNRATED),
        gate_record("a", lane="hunt", package_id="package-3"))
    record = IssueRecord.from_view(row)
    assert (record.outcome, record.rating.text, record.marks) == ("passed", "high", ())
    assert [(item["package_id"], item["outcome"]) for item in record.proposals] == [
        ("package-3", "passed"), ("package-1", "below_severity"), ("package-2", "not_scored")]
    assert summary["proposals"] == {"in": 3, "set_aside_but_passed_elsewhere": 2}
    assert [summary["lanes"][lane]["in"] for lane in ("lead", "hunt", "club")] == [1, 1, 0]
    assert summary["sast"]["in"] == summary["total"]["in"] == 1


def test_every_total_adds_up_and_names_its_reasons(tmp_path) -> None:
    summary, found = _merge(
        tmp_path, gate_record("a"), gate_record("b", rating=LOW), gate_record("c", reachability=NOT_REACHABLE),
        gate_record("d", lane="hunt", reachability=NO_PATH_BY_MODEL),
        gate_record("e", lane="hunt", rating=EXPLOITED, reachability=UNKNOWN),
        gate_record("f", lane="club", rating=LOW), gate_record("g", lane="club", reachability=MODEL_JUDGED),
        gate_record("h", reachability=NO_ROUTE_FOUND), gate_record("i", lane="club", reachability=MISSING_FACT),
        gate_record("j", lane="club", reachability=FILE_NOT_PARSED), lead_record("k", rating=UNRATED),
        gate_record("l", lane="hunt", reachability=FILE_NOT_BUILT))
    assert [row["issue_id"] for row in found] == sorted((*(claim_id(name) for name in "abcdefghijl"), lead_id("k")))
    for counts in (*summary["lanes"].values(), summary["sast"], summary["total"]):
        assert counts["in"] == sum(counts[outcome.value] for outcome in Outcome)
        steps = counts["steps"]
        assert steps["severity"]["passed"] == steps["reachability"]["in"]
        assert steps["reachability"]["in"] == sum(steps["reachability"][state] for state in REACHABILITY_STATES)
    total = summary["total"]
    assert (total["in"], total["passed"], total["below_severity"], total["not_scored"]) == (12, 3, 2, 1)
    reached = total["steps"]["reachability"]
    assert [reached[state] for state in REACHABILITY_STATES] == [1] * 9
    assert reached["basis"] == {"call_path": 1, "model_judged": 2}
    assert reached["unknown_because"] == {"unresolved_calls": 1}
    assert total["marks"] == {
        SEVERITY_NOT_RATED: 1, KEPT_FOR_TYPE: 0, REACHABLE_BY_MODEL: 1, REACHABILITY_UNKNOWN: 1, KEPT_WITHOUT_FACT: 0}
    assert total["steps"]["severity"]["usually_critical"] == {}
    assert summary["sast"]["in"] == 8


def test_an_issue_that_a_missing_fact_does_not_hold_is_counted_apart_for_the_tools_and_the_club(tmp_path) -> None:
    summary, _ = _merge(
        tmp_path, gate_record("a", reachability=WITHOUT_FACT), gate_record("b", lane="club", reachability=WITHOUT_FACT),
        gate_record("c", lane="club", reachability=WITHOUT_FACT), gate_record("d", reachability=MISSING_FACT),
        # Passed in one package because input reaches it: that says more than its weakness type.
        gate_record("e", reachability=WITHOUT_FACT), gate_record("e", lane="hunt", package_id="package-2"))
    assert [_counts(summary, name)["marks"][KEPT_WITHOUT_FACT] for name in ("sast", "club", "total")] == [1, 2, 3]
    assert (summary["total"]["passed"], summary["total"]["missing_fact"]) == (4, 1)


def test_held_issues_are_counted_by_reason_severity_and_step(tmp_path) -> None:
    critical = Rating("medium", "critical")
    summary, found = _merge(
        tmp_path, gate_record("a", rating=critical, reachability=NO_ROUTE_FOUND), gate_record("b", reachability=NO_ROUTE_FOUND),
        gate_record("c", rating=EXPLOITED, reachability=NO_ROUTE_FOUND), gate_record("d", lane="hunt", reachability=MISSING_FACT),
        gate_record("e", lane="club", rating=critical, reachability=MISSING_FACT),
        # Held in one package and passed in another: it goes on.
        gate_record("f", reachability=NO_ROUTE_FOUND), gate_record("f", lane="hunt", package_id="package-2"))
    assert Counter(row["outcome"] for row in found) == {"no_route_found": 3, "missing_fact": 2, "passed": 1}

    def held(name: str) -> dict:
        held = _counts(summary, name)["steps"]["reachability"]["held"]
        assert not any(held.pop("file_not_parsed").values()) and not any(held.pop("file_not_built").values())
        return {reason: {level: count for level, count in levels.items() if count} for reason, levels in held.items()}

    without_a_route = {"critical": 1, "high": 1, "not_rated": 1}
    assert held("lead") == {"no_route_found": without_a_route, "missing_fact": {}}
    assert held("sast") == {"no_route_found": without_a_route, "missing_fact": {"high": 1}}
    assert held("club") == {"no_route_found": {}, "missing_fact": {"critical": 1}}
    assert held("total") == {"no_route_found": without_a_route, "missing_fact": {"critical": 1, "high": 1}}
    assert summary["total"]["steps"]["reachability"]["missing_facts"] == {"class_of_the_object": 2}


def _counts(summary: dict, name: str) -> dict:
    return summary[name] if name in summary else summary["lanes"][name]


@pytest.mark.parametrize("proof", [False, True])
def test_a_review_names_only_the_outcomes_that_its_setting_allows(tmp_path, proof) -> None:
    vetting = VettingSettings(not_reachable_is_proof=proof)
    given = [NOT_REACHABLE] if proof else [NO_ROUTE_FOUND, MISSING_FACT]
    IssueGateWriter(tmp_path, "lead").add(gate_record("passed", vetting=vetting))
    for number, reached in enumerate(given):
        IssueGateWriter(tmp_path, "lead").add(gate_record(f"stopped-{number}", reachability=reached, vetting=vetting))
    merge_records(tmp_path, tmp_path / "out", vetting=vetting)
    files = [(tmp_path / "out" / name).read_text() for name in ("summary.json", "records.jsonl")]
    # The setting's own name is no statement about an issue.
    text = "".join(files).replace("not_reachable_is_proof", "")
    assert [word in text for word in ("not reachable", "not_reachable")] == [proof, proof]
    assert [word in text for word in ("not ruled out", "no_route_found", "missing_fact", "missing fact")] == [not proof] * 4


@pytest.mark.parametrize("proof", [False, True])
@pytest.mark.parametrize(("state", "one", "several"), [
    (FILE_NOT_PARSED, "1 issue is held because tree-sitter has no usable output for its file",
     "2 issues are held because tree-sitter has no usable output for their files"),
    (FILE_NOT_BUILT, "1 issue is held because its file is in no analysed build",
     "2 issues are held because their files are in no analysed build"),
], ids=["not-parsed", "not-built"])
def test_the_limits_of_a_review_say_how_many_issues_wait_for_a_file(tmp_path, proof, state, one, several) -> None:
    vetting = VettingSettings(not_reachable_is_proof=proof)
    for name, lane, reached in (("a", "lead", state), ("a", "hunt", state), ("c", "hunt", REACHABLE), ("b", "club", state)):
        IssueGateWriter(tmp_path, lane).add(gate_record(name, lane=lane, reachability=reached, vetting=vetting))
        summary = merge_records(tmp_path, tmp_path / "out" / f"{name}-{lane}", vetting=vetting)
        assert summary["reachability_limits"] == [several if name == "b" else one]
    assert (summary["total"]["passed"], summary["total"][state.state]) == (1, 2)
    held = summary["total"]["steps"]["reachability"]["held"][state.state]
    assert (held["high"], sum(held.values())) == (2, 2)


@pytest.mark.parametrize(("several", "text"), [(False, "1 issue, which"), (True, "2 issues, which")])
def test_the_places_without_a_function_are_counted_by_what_the_builds_know(tmp_path, several, text) -> None:
    """Only a file that no build has can hold an issue. A path that no store says anything about is a limit, too."""
    unseen, no_function = (replace(UNKNOWN, place=place) for place in ("path_without_function_or_gap", "no_function_at_the_place"))
    summary, found = _merge(
        tmp_path, gate_record("a", reachability=unseen), gate_record("b", lane="hunt", reachability=no_function),
        gate_record("c", reachability=replace(FILE_NOT_BUILT, place="file_not_built")), gate_record("d", reachability=UNKNOWN),
        *([gate_record("e", lane="club", reachability=unseen)] if several else []))
    assert summary["total"]["steps"]["reachability"]["without_a_function"] == {
        "file_not_built": 1, "no_function_at_the_place": 1, "path_without_function_or_gap": 1 + several}
    assert summary["reachability_limits"] == ["1 issue is held because its file is in no analysed build",
        f"no program store has a function or a gap for the C or C++ file of {text} isn't held for that: the file was "
        "compiled but has no function, or no store has seen its path"]
    assert Counter(row["outcome"] for row in found) == {"passed": 3 + several, "file_not_built": 1}
    assert [IssueRecord.from_view(row).reachability.place for row in found if row["issue_id"] in map(claim_id, "bd")] == (
        [place for _, place in sorted([(claim_id("b"), "no_function_at_the_place"), (claim_id("d"), "")])])


def test_an_issue_without_a_score_waits_only_while_severity_filters(tmp_path) -> None:
    unscored = Rating(cause="refused", reported="high")
    everything = VettingSettings(SEVERITY_LEVELS)
    assert [record.outcome for record in (
        lead_record("a", rating=unscored), *(gate_record("a", lane=lane, rating=unscored) for lane in ("lead", "hunt", "club")))
        ] == ["not_scored"] * 4
    assert [record.outcome for record in (
        lead_record("a", rating=EXPLOITED), gate_record("a", rating=EXPLOITED), lead_record("a", rating=unscored, vetting=everything),
        gate_record("a", lane="club", rating=unscored, vetting=everything))] == ["passed"] * 4

    summary, found = _merge(
        tmp_path / "held", lead_record("a", rating=unscored), lead_record("b", rating=Rating()),
        gate_record("c", rating=unscored, leads=(lead_id("b"),)), lead_record("d"))
    assert {row["issue_id"]: (row["outcome"], row["rating"]["reported"]) for row in found} == {
        lead_id("a"): ("not_scored", "high"), claim_id("c"): ("not_scored", "high"), lead_id("d"): ("below_severity", None)}
    step = summary["total"]["steps"]["severity"]
    assert (step["in"], step["passed"], step["below_severity"], step["not_scored"]) == (3, 0, 1, 2)
    assert {level: count for level, count in step["not_scored_by_reported"].items() if count} == {"high": 2}

    IssueGateWriter(tmp_path / "all", "lead").add(lead_record("a", rating=unscored, vetting=everything))
    summary = merge_records(tmp_path / "all", tmp_path / "all/out", vetting=everything)
    assert "below_severity" in json.dumps(summary) and "not_scored" not in json.dumps(summary)


def test_the_label_of_a_held_issue_names_the_missing_facts() -> None:
    assert [gate_record("a", reachability=reached).label for reached in (NO_ROUTE_FOUND, MISSING_FACT)] == [
        "no route found, not ruled out", "no route found, not ruled out (missing fact: class of the object)"]


def test_usually_critical_types_are_counted_whether_they_were_kept_or_set_aside(tmp_path) -> None:
    sql = Rating("low", "low", critical_type="CWE-89")
    summary, found = _merge(
        tmp_path, gate_record("kept", lane="hunt", rating=KEPT),
        gate_record("kept-but-dead", rating=KEPT, reachability=NOT_REACHABLE),
        lead_record("lead-1", rating=sql), lead_record("lead-2", rating=sql), lead_record("lead-3", rating=USUALLY_CRITICAL),
        lead_record("plain"), gate_record("club", lane="club", rating=USUALLY_CRITICAL),
        # The worse rating is shown, and the type of the other one still counts.
        gate_record("twice", lane="club", rating=LOW), gate_record("twice", lane="club", package_id="b", rating=sql),
        # The hunt kept this one, so the club's is kept as well.
        gate_record("found-again", lane="club", rating=USUALLY_CRITICAL), gate_record("found-again", lane="hunt", rating=KEPT))

    def types(counts: dict) -> dict:
        return counts["steps"]["severity"]["usually_critical"]

    assert types(summary["lanes"]["lead"]) == summary["lead_scoring"]["usually_critical"] == {"CWE-787": 1, "CWE-89": 2}
    assert types(summary["lanes"]["hunt"]) == {}
    assert types(summary["total"]) == {"CWE-787": 2, "CWE-89": 3}
    assert [summary["lanes"][lane]["marks"][KEPT_FOR_TYPE] for lane in ("lead", "hunt", "club")] == [0, 2, 1]
    [twice] = [row["rating"] for row in found if row["issue_id"] == claim_id("twice")]
    assert (twice["ceiling"], twice["critical_type"]) == ("medium", "CWE-89")


def test_an_issue_kept_for_its_type_needs_the_severity_after_vetting_for_the_later_stages(tmp_path) -> None:
    review = AcceptedReview(tmp_path / "run")
    review.gate(*(gate_record(name, lane="hunt", rating=KEPT) for name in ("now-high", "still-low", "no-score")))
    review.sast("now-high", final="high")
    review.sast("still-low", final="low")
    review.sast("no-score", final=None)
    issues = filtered_issues(review.publish(), vetting=HIGH_AND_ABOVE)
    assert {issue.issue_id: issue.marks for issue in issues} == {
        claim_id("now-high"): (KEPT_FOR_TYPE,), claim_id("no-score"): (SEVERITY_NOT_RATED, KEPT_FOR_TYPE)}


def test_a_held_statement_with_the_id_of_one_that_goes_on_keeps_its_words_and_rating(tmp_path) -> None:
    review = AcceptedReview(tmp_path / "run")
    held = Rating("medium", "medium", "cheap-model", "only reads")
    review.gate(gate_record("a"), replace(gate_record("a", package_id="package-2"), statement="a  writes past\nits buffer"),
                replace(gate_record("a", lane="hunt", rating=held), statement="a reads past its buffer"))
    review.sast("a", final="high")
    [issue] = filtered_issues(review.publish(), vetting=HIGH_AND_ABOVE)
    assert issue.record.statement == "a writes past its buffer"
    assert [(item["lane"], item["outcome"], item.get("statement"), item.get("rating")) for item in issue.record.proposals] == [
        ("hunt", "below_severity", "a reads past its buffer", held.view()),
        ("lead", "passed", None, None), ("lead", "passed", None, None)]


def test_a_cvss_score_stays_apart_from_a_models_rating(tmp_path) -> None:
    judged = Rating("high", "high", "m", "writes past the end", ("src/a.c:7", "src/a.c:9"))
    summary, found = _merge(tmp_path, gate_record("a", rating=judged),
                            gate_record("b", rating=Rating("critical", "critical", basis="cvss")),
                            gate_record("c", lane="club", rating=UNRATED))
    ratings = {row["issue_id"]: IssueRecord.from_view(row).rating for row in found}
    assert ratings[claim_id("a")] == judged and ratings[claim_id("b")].basis == "cvss"
    assert [summary[name]["steps"]["severity"]["from_cvss"] for name in ("sast", "total")] == [1, 1]
    with pytest.raises(ValueError, match="basis"):
        Rating("high", basis="guess")


def test_the_best_of_two_records_of_one_package_decides(tmp_path) -> None:
    club = IssueGateWriter(tmp_path, "club")
    for scope, reached in (("club@attempt-1", REACHABLE), ("club@attempt-2", NOT_REACHABLE)):
        club.start(scope)
        club.add(gate_record("a", lane="club", reachability=reached), scope)
    summary, [row] = _merge(tmp_path)
    assert (row["outcome"], [item["outcome"] for item in row["proposals"]]) == ("passed", ["passed", "not_reachable"])
    assert (summary["total"]["in"], summary["proposals"]["in"]) == (1, 2)


def test_a_repeated_package_replaces_only_its_own_rows(tmp_path) -> None:
    writer = IssueGateWriter(tmp_path, "lead")
    for record in (gate_record("a"), gate_record("b"), gate_record("c", package_id="package-2")):
        writer.add(record)
    writer.start("package-1")
    _summary, found = _merge(tmp_path, gate_record("a", rating=LOW))
    assert {row["issue_id"]: row["outcome"] for row in found} == {
        claim_id("a"): "below_severity", claim_id("c"): "passed"}


def test_a_lead_below_the_line_is_listed_without_a_package(tmp_path) -> None:
    writer = IssueGateWriter(tmp_path, "lead")
    writer.start(LEAD_SCOPE)
    writer.add(lead_record("dropped-by-the-second-try"))
    writer.start(LEAD_SCOPE)
    for record in (lead_record("low"), lead_record("high", rating=Rating("high")), gate_record("a")):
        writer.add(record)
    with pytest.raises(ValueError, match="needs a package"):
        gate_record("b", lane="hunt", package_id="")
    summary, found = _merge(tmp_path)
    # The lead that goes on is counted by the claims of its package.
    assert {row["issue_id"]: row["outcome"] for row in found} == {
        lead_id("low"): "below_severity", claim_id("a"): "passed"}
    [row] = [row for row in found if row["issue_id"] == lead_id("low")]
    assert (row["package_id"], row["tools"], row["rating"]["ceiling"]) == ("", ["codeql"], "low")
    assert row["locations"] == [{"path": "src/low.c", "start_line": 3, "end_line": None, "function": None}]
    assert (summary["total"]["in"], summary["lanes"]["lead"]["below_severity"]) == (2, 1)
    assert {key: summary["lead_scoring"][key] for key in ("in", "passed", "below_severity")} == {
        "in": 2, "passed": 1, "below_severity": 1}


@pytest.mark.parametrize(("rating", "outcome"), [(Rating("high"), "passed"), (LOW, "below_severity")])
def test_a_lead_and_the_claim_about_it_are_one_issue(tmp_path, rating, outcome) -> None:
    names = (lead_id("x"), lead_id("never-scored"))
    summary, [row] = _merge(tmp_path, lead_record("x"), gate_record("a", lane="hunt", rating=rating, leads=names))
    assert (row["issue_id"], row["outcome"], row["statement"]) == (claim_id("a"), outcome, "a writes past its buffer")
    assert (row["leads"], row["tools"]) == (sorted(names), ["codeql"])
    assert summary["total"]["in"] == summary["sast"]["in"] == 1
    assert [summary["lanes"][lane]["in"] for lane in ("lead", "hunt")] == [1, 1]


def _write_many(root: Path, start: int) -> None:
    writer = IssueGateWriter(root, "lead")
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda number: writer.add(gate_record(str(number))), range(start, start + 200)))


def test_threads_and_processes_write_to_one_package(tmp_path) -> None:
    with ProcessPoolExecutor(2, mp_context=get_context("spawn")) as pool:
        list(pool.map(_write_many, [tmp_path] * 2, [0, 200]))
    summary, found = _merge(tmp_path)
    assert summary["total"]["passed"] == len(found) == 400


def test_the_running_review_reads_who_goes_on_from_the_same_records(tmp_path) -> None:
    records = [
        gate_record("one-of-two", rating=LOW), gate_record("one-of-two", lane="hunt", package_id="package-2"),
        gate_record("low", rating=LOW), gate_record("unreachable", reachability=NOT_REACHABLE),
        gate_record("unknown", reachability=UNKNOWN), lead_record("low-lead")]
    summary, found = _merge(tmp_path, *records)
    decisions = gate_decisions(tmp_path)
    assert decisions == {claim_id("one-of-two"): True, claim_id("low"): False, claim_id("unreachable"): False,
                         claim_id("unknown"): True}
    assert {issue for issue, goes_on in decisions.items() if goes_on} == {
        row["issue_id"] for row in found if row["outcome"] == "passed"}
    assert summary["total"]["passed"] == 2


def test_vetted_findings_without_a_record_are_named(tmp_path) -> None:
    writer = IssueGateWriter(tmp_path, "lead")
    for record in (gate_record("passed"), gate_record("set-aside", reachability=NOT_REACHABLE), lead_record("only-a-lead")):
        writer.add(record)
    summary = merge_records(tmp_path, tmp_path / "out", vetting=HIGH_AND_ABOVE, vetted=[
        claim_id(name) for name in ("lost-b", "passed", "set-aside", "lost-a")])
    assert summary is not None
    assert summary["vetted_without_record"] == sorted([claim_id("lost-a"), claim_id("lost-b")])
    assert claim_id("lost-a") not in gate_decisions(tmp_path)


def test_a_damaged_row_stops_the_merge_and_the_running_review(tmp_path) -> None:
    IssueGateWriter(tmp_path, "lead").add(gate_record("a"))
    [path] = (tmp_path / "issue-gate/rows/lead").iterdir()
    path.write_bytes(path.read_bytes()[:-20])
    with pytest.raises(IntegrityError, match=f"{path.name}:1"):
        merge_records(tmp_path, tmp_path / "out", vetting=HIGH_AND_ABOVE)
    with pytest.raises(IntegrityError, match=f"{path.name}:1"):
        gate_decisions(tmp_path)


def test_a_gate_that_did_not_run_leaves_no_files(tmp_path) -> None:
    assert merge_records(tmp_path, tmp_path / "out", vetting=HIGH_AND_ABOVE) is None
    assert not (tmp_path / "out").exists()
    with pytest.raises(IntegrityError, match="no records"):
        gate_decisions(tmp_path)
    start_records(tmp_path)
    assert gate_decisions(tmp_path) == {}
    summary, found = _merge(tmp_path)
    assert (summary["total"]["in"], found) == (0, [])


def _review(tmp_path: Path) -> AcceptedReview:
    review = AcceptedReview(tmp_path / "run")
    review.gate(gate_record("passed", leads=(lead_id("later-a-claim"),)), gate_record("medium-now"), gate_record("range"), gate_record("unproved"),
                gate_record("unrated", rating=EXPLOITED), gate_record("never-vetted"),
                gate_record("set-aside", reachability=NO_ROUTE_FOUND), gate_record("low", rating=LOW),
                gate_record("club", lane="club"), gate_record("club-medium", lane="club"),
                lead_record("lead-only"), lead_record("later-a-claim"))
    review.sast("passed")
    review.sast("medium-now", final="medium")
    review.sast("range", "supported", final=("low", "high"))
    review.sast("unproved", "insufficient_evidence")
    review.sast("unrated", final=None)
    review.sast("set-aside")
    review.sast("no-record")
    review.club("club")
    review.club("club-medium", rating="medium")
    review.publish()
    return review


def test_later_stages_get_only_what_passed_and_still_reaches_the_setting(tmp_path) -> None:
    root = _review(tmp_path).run_root
    issues = {issue.issue_id: issue for issue in filtered_issues(root, vetting=HIGH_AND_ABOVE)}
    assert set(issues) == {claim_id(name) for name in
                           ("passed", "range", "unproved", "unrated", "no-record", "club")}
    passed, club = issues[claim_id("passed")], issues[claim_id("club")]
    assert (passed.source, passed.gate, passed.severity.text) == ("sast", "passed", "high")
    assert passed.finding is not None and (root / passed.finding.path).is_file()
    # The club's CWE default isn't a score: the one before vetting still counts.
    assert (club.source, club.final, club.severity.text) == ("club", None, "high")
    assert club.club is not None and club.club["severity"] == "medium"
    assert issues[claim_id("unrated")].marks == (SEVERITY_NOT_RATED,)
    assert (issues[claim_id("unproved")].finding, issues[claim_id("no-record")].gate) == (None, "no_record")
    supported = filtered_issues(root, states=("supported",), vetting=HIGH_AND_ABOVE)
    assert [issue.issue_id for issue in supported] == [claim_id("range")]


def test_reports_get_the_rest(tmp_path) -> None:
    root = _review(tmp_path).run_root
    assert {record.issue_id: record.label for record in set_aside_issues(root)} == {
        claim_id("set-aside"): "no route found, not ruled out", claim_id("low"): "not vetted", lead_id("lead-only"): "not vetted"}
    assert {issue.issue_id for issue in vetted_issues(root, vetting=HIGH_AND_ABOVE) if not issue.goes_on} == {
        claim_id(name) for name in ("medium-now", "set-aside", "club-medium")}
    totals = stream_totals(root, vetting=HIGH_AND_ABOVE)
    assert totals["gate"]["total"]["in"] == len(list(gate_records(root))) == 11
    assert totals["vetted"] == {
        "sast": {"in": 7, "goes_on": 5, "final_severity_below": 1, "set_aside_by_gate": 1, "without_gate_record": 1},
        "club": {"in": 2, "goes_on": 1, "final_severity_below": 1, "set_aside_by_gate": 0, "without_gate_record": 0}}
    # Eleven with a record of the gate and one without.
    assert totals["distinct"] == {
        "in": 12, "goes_on": 6, "final_severity_below": 2, "set_aside_by_gate": 3, "passed_but_not_vetted": 1}


def test_an_older_review_stays_readable_with_its_own_setting(tmp_path) -> None:
    review = AcceptedReview(tmp_path / "run")
    review.sast("high")
    review.sast("medium", final="medium")
    review.club("club")
    root = review.publish()
    assert frozen_vetting(root) == parse_vetting(
        {"severities": ["critical", "high", "medium", "low", "info"], "reachable_only": False, "not_reachable_is_proof": True,
         "allow_missing_reachability": True, "allow_files_not_built": True})
    assert [(issue.gate, issue.source) for issue in filtered_issues(root)] == [
        ("not_in_this_run", "sast"), ("not_in_this_run", "sast"), ("not_in_this_run", "club")]
    assert {issue.issue_id for issue in filtered_issues(root, vetting=HIGH_AND_ABOVE)} == {
        claim_id("high"), claim_id("club")}
    assert stream_totals(root)["gate"] == "not_in_this_run"
    assert list(gate_records(root)) == list(set_aside_issues(root)) == []


def test_every_job_reads_with_the_setting_of_the_review(tmp_path) -> None:
    root = _review(tmp_path).run_root
    job = SimpleNamespace(run_root=root, config=SimpleNamespace(vetting=VettingSettings(("critical",))),
                          inputs=lambda artifact: resolve_artifact_inputs(root, artifact))
    assert list(filtered_issues(job)) == list(filtered_issues(root)) != list(filtered_issues(root, vetting=job.config.vetting))


def test_one_entry_for_an_issue_of_both_cohorts(tmp_path) -> None:
    review = AcceptedReview(tmp_path / "run")
    for name in ("both", "sast-open", "sast-low"):
        review.club(name)
    review.sast("both")
    review.sast("sast-open", "unresolved")
    review.sast("sast-low", final="low")
    root = review.publish()
    assert [(issue.issue_id, issue.source) for issue in filtered_issues(root, vetting=HIGH_AND_ABOVE)].count(
        (claim_id("both"), "club")) == 1
    chosen = filtered_by_id(root, vetting=HIGH_AND_ABOVE)
    assert {issue_id: issue.source for issue_id, issue in chosen.items()} == {
        claim_id("both"): "sast", claim_id("sast-open"): "club"}
