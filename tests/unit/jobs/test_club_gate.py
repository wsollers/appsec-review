"""The club's propositions are rated and checked for reachability before the blind verifiers see them."""
from __future__ import annotations

import json
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config.inference_review import ClubVerificationSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.jobs.artifacts import INDEPENDENT_CLUB_VERIFICATION
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    verify_independent_club_propositions,
)
from appsec_review.observability.findings.independent_club import _enrich_propositions
from appsec_review.review.claims import claim_identity
from appsec_review.review.club_gate import ClaimPlaces, check_ratings, decision, gate_propositions
from appsec_review.review.independent_club import deduplicate_verifier_propositions
from appsec_review.review.issue_stream import (
    IssueGateWriter, Rating, decide, filtered_issues, gate_decisions, gate_records, merge_records, set_aside_issues,
)
from appsec_review.review.lead_first_check import LeadCheckOutageError, UnusableAnswersError
from appsec_review.review.ledger import ClaimView
from appsec_review.review.models import Claim, ClaimState, Lane, SecurityPredicate
from appsec_review.review.pre_vetting import IssueLocation, scored_with
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.ship_block import SEVERITY_PROVIDER
from appsec_review.storage import atomic_json
from tests.issue_stream_support import REACHABLE, complete, write_vetted
from tests.unit.jobs.test_club_bridge_streaming_concurrency import (  # noqa: F401 - _no_fsync is a fixture
    REPO_ROOT, SNAPSHOT, _build_two_hop_club_fixture, _labels_by_kind, _no_fsync, _publish_club_handoff,
)
from tests.unit.review.test_claim_gate import EVERY_SEVERITY, PathJudge
from tests.unit.review.test_issue_gate import StopJudge, gate
from tests.unit.review.test_pre_vetting import _context, fresh, settings  # noqa: F401 - pytest fixtures
from tests.unit.review.test_reach_judgments import Core

SCORE = "appsec-review/pre-vetting-score-result/1"
WORKER = "src/service/worker.cpp"
WORKER_LINES = ["int dispatch_job(const char* cmd) {", "    return run_worker_cmd(cmd);", "}",
                "int run_worker_cmd(const char* cmd) {", "    return exec_shell_sink(cmd);", "}"]
LONG = "src/long.cpp"
FLAW = 650


class Model:
    """Rates every claim ``severity``, naming the line that holds ``cite``, and supports whatever it has to verify.

    ``severity`` can also have a level for each statement.
    """

    def __init__(self, severity: str | dict[str, str] = "high", cite: str = "") -> None:
        self.severity, self.cite = severity, cite
        self.rated: list[Any] = []
        self.verified: list[str] = []
        self._lock = threading.Lock()

    def __call__(self, request: Any, *, timeout_seconds: int) -> ModelResult:
        if request.schema != SCORE:
            assert request.role == "independent_verifier"
            with self._lock:
                self.verified.append(request.task_input["input"]["claim"]["proposition_id"])
            return ModelResult(proposal={"action": "final", "result": _supported(request)},
                               input_tokens=85, output_tokens=40)
        with self._lock:
            self.rated.append(request)
        shown = request.task_input["sources"]
        cited = {label: f"{label}:{text.partition('|')[0]}" for label, source in shown.items()
                 for text in source["text"] if self.cite in text}
        return ModelResult({"schema": SCORE, "items": [{
            "issue_id": row["issue_id"], "ceiling": None, "depends_on": None,
            "severity": self.severity if isinstance(self.severity, str) else self.severity[row["statement"]],
            "reason": "As the source shows.", "lines": [cited[label] for label in row["sources"] if label in cited][:1],
        } for row in request.task_input["issues"]]}, input_tokens=100, output_tokens=10)

    @property
    def sources(self) -> list[dict[str, Any]]:
        """What the first rating request showed."""
        return list(self.rated[0].task_input["sources"].values())


def _supported(request: Any) -> dict[str, Any]:
    label = _labels_by_kind(request)
    supports = {"affected_construct": [label["sink_site"], label["symbol"]],
                "source_to_sink_reachability": [label["call_site"]], "missing_or_ineffective_guard": [label["symbol"]]}
    return {"schema": "appsec-review/verifier-compact/1", "disposition": "supported", "why": "The slice shows the call.",
            "per_predicate": {
                "attacker_input_control": {"stance": "unresolved", "cites": [], "why": "No entry point."},
                **{part: {"stance": "supports", "cites": cites, "why": "Seen."} for part, cites in supports.items()}}}


@pytest.fixture
def club(tmp_path: Path) -> dict[str, Any]:
    return _build_two_hop_club_fixture(tmp_path, include_second_hop=False, max_reanalysis_bounces=0)


def _verify(club: dict[str, Any], model: Model, issue_gate: Any, files: Any = None) -> tuple[Any, dict[str, Any]]:
    sources = AcceptedFunctionSources(Core({WORKER: WORKER_LINES} if files is None else files), job_id="job")
    verified = verify_independent_club_propositions(
        unit=club["unit"], scope=club["scope"], settings=club["settings"], repository_root=REPO_ROOT, infer=model,
        schemas=club["schemas"], projection=club["projection"], issue_gate=issue_gate,
        open_sources=lambda: (sources, lambda: None))
    return verified, read_bound_json(club["run_root"], verified.report_ref)


def _gated(root: Path, settings: Any, model: Model, places: ClaimPlaces, files: dict[str, list[str]], prop: Any,  # noqa: F811
           judge: Any = None, stop: Any = None) -> Any:
    record, = gate_propositions(
        gate(root, judge or PathJudge({})), [prop], places=[places], context=_context(root, settings, model),
        settings=settings, open_sources=lambda: (AcceptedFunctionSources(Core(files), job_id="job"), lambda: None),
        slots=1, stop=stop)
    return record


def _long(lines: int = 900, filler: str = "    step({n});") -> list[str]:
    """A function of ``lines`` lines with its flaw on line ``FLAW``."""
    body = [filler.format(n=n) for n in range(2, lines)]
    body[FLAW - 2] = "    copy(buffer, packet, size);"
    return ["int run(char* packet, int size) {", *body, "}"]


def test_a_proposition_rated_below_the_line_gets_no_verifier_and_is_listed(club, tmp_path) -> None:
    model, judge = Model("low", cite="exec_shell_sink"), PathJudge({})
    verified, report = _verify(club, model, gate(tmp_path / "gate", judge))

    assert (model.verified, judge.asked) == ([], [])                                 # severity first, and it costs nothing more
    assert {name: count for name, count in verified.counts.items() if count} == {
        "propositions_total": 1, "places_total": 1, "not_vetted": 1}
    assert report["propositions"] == []
    row, = report["not_vetted"]
    prop = club["prop"]
    assert {key: row[key] for key in ("proposition_id", "claim_id", "area_id", "cwe_id", "outcome", "reachability")} == {
        "proposition_id": prop.proposition_id, "claim_id": prop.claim_id, "area_id": "area:worker", "cwe_id": "CWE-78",
        "outcome": "below_severity", "reachability": None}
    assert row["rating"]["floor"] == "low" and row["rating"]["lines"] == [f"{WORKER}:5"]
    assert not {"false", "safe", "rejected"} & set(row["label"].lower().split())


def test_a_proposition_that_no_input_reaches_gets_no_verifier_and_is_listed(club, tmp_path) -> None:
    model, judge = Model(), PathJudge({WORKER: "not_reachable"})
    verified, report = _verify(club, model, gate(tmp_path / "gate", judge, vetting=EVERY_SEVERITY))

    assert (model.rated, model.verified) == ([], [])                                 # every severity goes on, so none is asked for
    assert sorted(judge.where) == [(WORKER, 4), (WORKER, 5)]                         # what it is about, not the rest of its evidence
    assert (verified.counts["propositions_total"], verified.counts["not_vetted"]) == (1, 1)
    assert [row["outcome"] for row in report["not_vetted"]] == ["not_reachable"]


@pytest.mark.parametrize("cite", ["exec_shell_sink", "int run("], ids=["rating", "evidence"])
@pytest.mark.parametrize(("reached", "outcome"), [(WORKER, "passed"), ("elsewhere", "not_reachable")])
def test_a_proposition_about_the_wrong_function_is_judged_where_its_rating_and_its_evidence_point(
        club, tmp_path, settings, cite, reached, outcome) -> None:  # noqa: F811
    files = {LONG: _long(), WORKER: WORKER_LINES}
    judge = PathJudge({LONG: "not_reachable", WORKER: "not_reachable", reached: "reachable"})
    sources = AcceptedFunctionSources(Core(files), job_id="job")
    sources.parsed = lambda _path, *, name: None                                     # this core has no syntax index
    record, = gate_propositions(
        gate(tmp_path, judge, cited_code=sources.cited_code), [club["prop"]],
        places=[ClaimPlaces((IssueLocation(LONG, 1, 1),), evidence=(IssueLocation(WORKER, 5, 5),))],
        context=_context(tmp_path, settings, Model(cite=cite)), settings=settings,
        open_sources=lambda: (sources, lambda: None), slots=1)
    assert record.outcome == outcome
    published = decision(record)
    assert [(place["path"], place["line"], place["from"], place["state"]) for place in published["places"]] == [
        (LONG, 1, ["finder"] if cite == "exec_shell_sink" else ["finder", "rating"], "not_reachable"),
        (WORKER, 5, ["rating", "evidence"] if cite == "exec_shell_sink" else ["evidence"],
         "reachable" if outcome == "passed" else "not_reachable")]


def test_a_credential_that_lies_open_is_verified_even_if_nothing_calls_the_code(club, tmp_path, settings) -> None:  # noqa: F811
    place = ClaimPlaces((IssueLocation(WORKER, 5, 5),))
    outcomes = {weakness: _gated(
        tmp_path / weakness, settings, Model(), place, {WORKER: WORKER_LINES}, replace(club["prop"], cwe_id=weakness),
        PathJudge({WORKER: "not_reachable"})).outcome.value for weakness in ("CWE-522", "CWE-78")}
    assert outcomes == {"CWE-522": "passed", "CWE-78": "not_reachable"}


@pytest.mark.parametrize(("severity", "gated", "rated"), [
    ("high", True, 1),                                      # severe, and nothing says whether input reaches it
    ("low", False, 0),                                      # no gate
])
def test_everything_else_is_verified(club, tmp_path, severity, gated, rated) -> None:
    model = Model(severity)
    verified, report = _verify(club, model, gate(tmp_path / "gate", PathJudge({})) if gated else None)

    assert (len(model.rated), model.verified) == (rated, [club["prop"].proposition_id])
    assert (verified.counts["supported"], verified.counts["not_vetted"], report["not_vetted"]) == (1, 0, [])


def test_a_proposition_whose_low_rating_rests_on_no_shown_source_waits(club, tmp_path) -> None:
    model = Model("low")
    verified, report = _verify(club, model, gate(tmp_path / "gate", PathJudge({})), {})

    assert (len(model.rated), model.verified, verified.counts["not_vetted"]) == (1, [], 1)
    assert [row["outcome"] for row in report["not_vetted"]] == ["not_scored"]


@pytest.mark.parametrize(("calls", "outcome"), [(0, "not_scored"), (None, "below_severity")])
def test_a_budget_that_ends_before_every_proposition_has_a_score_is_a_gap(club, tmp_path, calls, outcome) -> None:
    if calls is not None:
        club["settings"] = replace(club["settings"], budgets=replace(club["settings"].budgets, max_model_turns=calls))
    model = Model("low", cite="exec_shell_sink")
    verified, report = _verify(club, model, gate(tmp_path / "gate", PathJudge({})))

    assert [row["outcome"] for row in report["not_vetted"]] == [outcome] and model.verified == []
    named = ["club_claim_scoring_unfinished: 0 failed and 1 waiting of 1: the review's call budget is used up (1)"]
    assert [gap for gap in verified.gaps if "scoring" in gap] == (named if calls == 0 else [])


def test_only_what_goes_on_is_verified_and_all_of_it_is_counted(club, tmp_path) -> None:
    prop = club["prop"]
    symbol, sink = prop.affected_entities
    caller = prop.admitted_evidence_ids[0]
    other = replace(prop, proposition_id="prop-other", area_id="area:other", affected_entities=(caller,),
                    claim_id=claim_identity((caller,), "CWE-78", SecurityPredicate.COMMAND_INJECTION))
    _publish_club_handoff(
        club["run_root"], target_snapshot=SNAPSHOT, manifest_sha=club["scope"].manifest_sha256,
        prod_pairs=(("job_target_catalog", "source"), ("job_code_graph_index", "graph")), propositions=[other, prop],
        board_items=[{"area_id": area, "component_id": "component:worker", "source_paths": [WORKER],
                      "entity_ids": sorted({caller, symbol, sink})} for area in ("area:other", "area:worker")])

    class LineJudge(PathJudge):
        def __call__(self, stores, items, output):
            return super().__call__(stores, [
                {**item, "path": "never.cpp" if item["line"] == 1 else WORKER} for item in items], output)

    model = Model()
    verified, report = _verify(club, model, gate(
        tmp_path / "gate", LineJudge({"never.cpp": "not_reachable"}), vetting=EVERY_SEVERITY))

    assert model.verified == [prop.proposition_id]
    assert [row["proposition_id"] for row in report["propositions"]] == [prop.proposition_id]
    assert [row["proposition_id"] for row in report["not_vetted"]] == ["prop-other"]
    assert (verified.counts["propositions_total"], verified.counts["supported"], verified.counts["not_vetted"]) == (2, 1, 1)


TWIN = "run_worker_cmd runs its argument as another user."


@pytest.mark.parametrize("order", [1, -1])
def test_statements_with_one_claim_id_are_rated_apart(club, tmp_path, settings, order) -> None:  # noqa: F811
    prop = club["prop"]
    props = [replace(prop, proposition_id="twin", neutral_predicate=TWIN), prop][::order]
    model = Model({TWIN: "low", prop.neutral_predicate: "high"}, cite="exec_shell_sink")
    records = dict(zip([given.proposition_id for given in props], gate_propositions(
        gate(tmp_path, PathJudge({})), props, places=[ClaimPlaces((IssueLocation(WORKER, 5, 5),))] * 2,
        context=_context(tmp_path, settings, model), settings=settings, slots=1,
        open_sources=lambda: (AcceptedFunctionSources(Core({WORKER: WORKER_LINES}), job_id="job"), lambda: None))))

    assert {name: (record.outcome, record.statement) for name, record in records.items()} == {
        "twin": ("below_severity", TWIN), prop.proposition_id: ("passed", prop.neutral_predicate)}
    assert len({record.issue_id for record in records.values()} - {prop.claim_id}) == 1      # one of them keeps the claim id


AGAIN = "dispatch_job forwards its command string into run_worker_cmd, which hands it to exec_shell_sink unchecked."


def _publish(club: dict[str, Any], props: list[Any]) -> None:
    _publish_club_handoff(
        club["run_root"], target_snapshot=SNAPSHOT, manifest_sha=club["scope"].manifest_sha256,
        prod_pairs=(("job_target_catalog", "source"), ("job_code_graph_index", "graph")), propositions=props,
        board_items=[{"area_id": area, "component_id": "component:worker", "source_paths": [WORKER],
                      "entity_ids": sorted({*club["prop"].affected_entities, *club["prop"].admitted_evidence_ids})}
                     for area in sorted({prop.area_id for prop in props})])


def test_a_claim_said_twice_is_verified_once_and_both_are_reported(club, tmp_path) -> None:
    prop = club["prop"]
    again = replace(prop, proposition_id="prop-again", area_id="area:other", neutral_predicate=AGAIN, claim_id="claim:again")
    _publish(club, [again, prop])
    model = Model({AGAIN: "high", prop.neutral_predicate: "critical"}, cite="exec_shell_sink")
    verified, report = _verify(club, model, gate(tmp_path / "gate", PathJudge({})))

    assert model.verified == [prop.proposition_id]                                   # the one with the higher rating
    checked, = report["propositions"]
    assert checked["stands_for"] == [{
        "proposition_id": "prop-again", "claim_id": "claim:again", "area_id": "area:other", "statement": AGAIN,
        "affected_entities": list(prop.affected_entities), "lines": [f"{WORKER}:5"]}]
    row, = report["not_vetted"]
    assert (row["proposition_id"], row["outcome"], row["represented_by"], row["rating"]["floor"]) == (
        "prop-again", "same_claim_as_another", prop.proposition_id, "high")
    assert {name: verified.counts[name] for name in (
        "propositions_total", "supported", "not_vetted", "same_claim_as_another")} == {
        "propositions_total": 2, "supported": 1, "not_vetted": 1, "same_claim_as_another": 1}
    assert [gap.rpartition(": ")[2] for gap in report["gaps"] if "without a real challenge" in gap] == [prop.proposition_id]


def test_a_claim_left_out_by_the_settings_is_reported_as_not_verified(club, tmp_path) -> None:
    prop = club["prop"]
    _publish(club, [replace(prop, proposition_id="prop-other", neutral_predicate=TWIN, claim_id="claim:other"), prop])
    ratings = {TWIN: "high", prop.neutral_predicate: "critical"}
    club["settings"] = replace(club["settings"], club_verification=ClubVerificationSettings(max_claims=1))
    model = Model(ratings, cite="exec_shell_sink")
    verified, report = _verify(club, model, gate(tmp_path / "gate", PathJudge({})))

    assert model.verified == [prop.proposition_id]
    row, = report["not_vetted"]
    assert (row["proposition_id"], row["outcome"], row["left_out_by"], row["rating"]["floor"], row["reachability"]["state"]) == (
        "prop-other", "not_verified_by_choice", "max_claims", "high", "unknown")
    assert verified.counts["not_verified_by_choice"] == verified.counts["not_vetted"] == 1
    assert [gap for gap in report["gaps"] if "club_verification leaves them out" in gap] == [
        "independent_club_verification: 1 claims of the club passed the issue gate and were not verified, because "
        "club_verification leaves them out (max_claims = 1): 1 rated high to high with an open route"]


class Torn(Model):
    """Finds that the code contradicts ``TWIN``."""

    def __call__(self, request: Any, *, timeout_seconds: int) -> ModelResult:
        answer = super().__call__(request, timeout_seconds=timeout_seconds)
        if request.schema != SCORE and request.task_input["input"]["claim"]["proposition_id"] == "prop-twin":
            guard = {"stance": "contradicts", "cites": [_labels_by_kind(request)["symbol"]], "why": "It keeps its user."}
            answer.proposal["result"] = {**answer.proposal["result"], "disposition": "contradicted",
                                         "per_predicate": {"missing_or_ineffective_guard": guard}}
        return answer


@pytest.mark.parametrize("order", [1, -1])
def test_statements_with_one_claim_id_are_verified_and_reported_apart(club, tmp_path, order) -> None:
    prop = club["prop"]
    props = deduplicate_verifier_propositions([replace(prop, proposition_id="prop-twin", neutral_predicate=TWIN), prop][::order])
    _publish_club_handoff(
        club["run_root"], target_snapshot=SNAPSHOT, manifest_sha=club["scope"].manifest_sha256,
        prod_pairs=(("job_target_catalog", "source"), ("job_code_graph_index", "graph")), propositions=list(props),
        board_items=[{"area_id": prop.area_id, "component_id": "component:worker", "source_paths": [WORKER],
                      "entity_ids": sorted({*prop.affected_entities, *prop.admitted_evidence_ids})}])
    model = Torn()
    verified, report = _verify(club, model, None)

    assert sorted(model.verified) == sorted([prop.proposition_id, "prop-twin"])
    rows = {row["statement"]: row for row in report["propositions"]}
    assert {text: (row["proposition_id"], row["state"], row["same_place_as"]) for text, row in rows.items()} == {
        prop.neutral_predicate: (prop.proposition_id, "supported", ["prop-twin"]),
        TWIN: ("prop-twin", "contradicted", [prop.proposition_id])}
    assert len({row["claim_id"] for row in rows.values()}) == len({row["verifier_cell_id"] for row in rows.values()}) == 2
    assert {name: verified.counts[name] for name in (
        "propositions_total", "supported", "contradicted", "places_total", "places_evaluated", "places_supported",
        "places_confirmed")} == {"propositions_total": 2, "supported": 1, "contradicted": 1, "places_total": 1,
                                 "places_evaluated": 1, "places_supported": 1, "places_confirmed": 0}


@pytest.mark.parametrize("order", [1, -1])
@pytest.mark.parametrize("held", ["", "twin", "known"])
def test_later_stages_get_each_statement_of_two_areas_with_its_own_record(club, tmp_path, order, held) -> None:
    prop = club["prop"]
    raw = [replace(prop, proposition_id="prop-twin", area_id="area:other", neutral_predicate=TWIN), prop][::order]
    assert len({given.claim_id for given in raw}) == 1
    props = deduplicate_verifier_propositions(raw)
    _publish_club_handoff(
        club["run_root"], target_snapshot=SNAPSHOT, manifest_sha=club["scope"].manifest_sha256,
        prod_pairs=(("job_target_catalog", "source"), ("job_code_graph_index", "graph")), propositions=list(props),
        board_items=[{"area_id": area, "component_id": "component:worker", "source_paths": [WORKER],
                      "entity_ids": sorted({*prop.affected_entities, *prop.admitted_evidence_ids})}
                     for area in ("area:other", prop.area_id)])
    names = {"twin": TWIN, "known": prop.neutral_predicate}
    levels = {text: "low" if name == held else "high" for name, text in names.items()}
    issue_gate, attempt = gate(tmp_path / "gate", PathJudge({})), Path(club["unit"].job.attempt_root)
    _verify(club, Model(levels, cite="exec_shell_sink"), issue_gate)
    merge_records(tmp_path / "gate", attempt / "out/issue_gate", vetting=issue_gate.vetting)
    write_vetted(attempt / "out", [])
    complete(attempt)

    claim_ids = {given.neutral_predicate: given.claim_id for given in props}
    assert len(set(claim_ids.values())) == 2 and prop.claim_id in claim_ids.values()
    assert {(record.issue_id, record.statement, record.outcome, record.rating.floor, len(record.proposals))
            for record in gate_records(club["run_root"])} == {
        (claim_ids[text], text, "below_severity" if level == "low" else "passed", level, 1) for text, level in levels.items()}
    issues = list(filtered_issues(club["run_root"], vetting=issue_gate.vetting))
    assert sorted((issue.issue_id, issue.claim["statement"], issue.record.statement, issue.gate, issue.state)
                  for issue in issues) == sorted(
        (claim_ids[text], text, text, "passed", "supported") for text, level in levels.items() if level == "high")
    assert [record.statement for record in set_aside_issues(club["run_root"])] == ([names[held]] if held else [])


@pytest.mark.parametrize(("lane", "after_vetting", "said"), [
    ("high", "medium", "high"),
    ("low", None, "high"),                                  # held by the gate, so it isn't in the ledger
    ("high", "high", "low"),
    ("high", "high", "high"),
])
def test_a_club_statement_and_a_lane_claim_with_one_id_are_two_issues(club, tmp_path, lane, after_vetting, said) -> None:
    prop, attempt = club["prop"], Path(club["unit"].job.attempt_root)
    issue_gate = gate(attempt, PathJudge({}))
    IssueGateWriter(attempt, "lead").add(decide(
        issue_id=prop.claim_id, lane="lead", package_id="package-1", weaknesses=("CWE-78",), statement=TWIN,
        locations=(), rating=Rating(lane, lane), reachability=REACHABLE, vetting=issue_gate.vetting))
    claims = {} if after_vetting is None else {prop.claim_id: ClaimView(
        claim=Claim(prop.claim_id, Lane.LEAD, "package-1", prop.affected_entities, prop.cwe_id, prop.security_predicate, (),
                    TWIN, ClaimState.SUPPORTED), history=(), proposal_sha256s=(), origin_lanes=(Lane.LEAD,))}
    club["projection"] = replace(club["projection"], claims=claims)
    model = Model(said, cite="exec_shell_sink")
    verified, report = _verify(club, model, issue_gate)
    decisions = gate_decisions(attempt, claims)
    merge_records(attempt, attempt / "out/issue_gate", vetting=issue_gate.vetting, claims=claims)
    write_vetted(attempt / "out", [{"claim_id": claim_id, "state": "supported"} for claim_id in claims])
    atomic_json(attempt / "out/scores_and_findings/scores.json", {"scores": [{
        "score_id": "score", "claim_id": claim_id, "provider": SEVERITY_PROVIDER, "technical_severity": after_vetting,
        "severity_assessment": {"rating": after_vetting, "severity_floor": after_vetting, "severity_ceiling": after_vetting},
    } for claim_id in claims]})
    complete(attempt)

    row, = (*report["propositions"], *report["not_vetted"])
    own_id = row["claim_id"]
    assert own_id != prop.claim_id and row["same_place_lane_claims"] == [{"claim_id": prop.claim_id, "lanes": ["lead"]}]
    assert decisions == {prop.claim_id: lane == "high", own_id: said == "high"}
    assert {(record.issue_id, record.statement, record.outcome) for record in gate_records(club["run_root"])} == {
        (prop.claim_id, TWIN, "passed" if lane == "high" else "below_severity"),
        (own_id, prop.neutral_predicate, "passed" if said == "high" else "below_severity")}
    issues = list(filtered_issues(club["run_root"], vetting=issue_gate.vetting))
    assert {(issue.source, issue.issue_id, issue.record.statement) for issue in issues} == {
        *([("sast", prop.claim_id, TWIN)] if after_vetting == "high" else []),
        *([("club", own_id, prop.neutral_predicate)] if said == "high" else [])}
    assert [(issue.claim["claim_id"], issue.claim["statement"]) for issue in issues if issue.source == "club"] == (
        [(own_id, prop.neutral_predicate)] if said == "high" else [])
    assert verified.counts["promoted_findings"] == len(model.verified) == int(said == "high")


UNRATED = ("club_claim_scoring_unrated: none of the claims of the club ({}) has a rating: {}. "
           "Those that are held as not scored were not vetted")
SOME = ("club_claim_scoring_unrated: {} claims of the club {} no rating: {}. "
        "Those that are held as not scored were not vetted")


class Refusing(Model):
    """No model rates a claim."""

    def __call__(self, request: Any, *, timeout_seconds: int) -> ModelResult:
        if request.schema == SCORE:
            raise ProviderError("Refused.", retryable=False, code="content_filter")
        return super().__call__(request, timeout_seconds=timeout_seconds)


def test_a_review_that_can_rate_no_claim_of_the_club_reports_that(club, tmp_path) -> None:
    model = Refusing()
    verified, _report = _verify(club, model, gate(tmp_path / "gate", PathJudge({})))
    assert not model.verified
    assert UNRATED.format(1, "refused: 1") in verified.gaps


@pytest.mark.parametrize(("areas", "stops", "gap"), [
    ([{"refused": 12}], True, None),
    ([{"refused": 6}, {"refused": 6}], True, None),
    ([{"refused": 12}, {None: 2}], False, SOME.format("12 of 14", "have", "refused: 12")),       # one odd area is no broken model
    ([{"refused": 2}, {"second_opinion_refused": 1}], False, UNRATED.format(3, "refused: 2, second_opinion_refused: 1")),
    ([{"refused": 2}, {"undecided": 1}], False, UNRATED.format(3, "refused: 2, undecided: 1")),
    ([{"refused": 2}, {"timeout": 1}], True, None),
    ([{"undecided": 2, "something new": 1}], True, None),                            # an unknown cause may pass
    ([{"timeout": 1}, {None: 1}], False, SOME.format("1 of 2", "has", "timeout: 1")),
    ([{"timeout": 4}, {None: 5}], False, SOME.format("4 of 9", "have", "timeout: 4")),
    ([{"budget": 12}, {"undecided": 1}], False, UNRATED.format(13, "budget: 12, undecided: 1")),    # not the model's doing
    ([{"budget": 12}, {None: 1}], False, None),                                      # which has a gap of its own
    ([{"stopped": 1}, {None: 1}], False, SOME.format("1 of 2", "has", "stopped: 1")),
    ([{None: 200, "refused": 12}], False, SOME.format("12 of 212", "have", "refused: 12")),
    ([{None: 5}], False, None),
])
def test_the_last_look_at_the_ratings_of_the_club(settings, areas, stops, gap) -> None:  # noqa: F811
    ratings = [(f"area-{number}", LOW if cause is None else Rating(cause=cause))
               for number, causes in enumerate(areas) for cause, count in causes.items() for _ in range(count)]
    if stops:
        with pytest.raises(UnusableAnswersError, match="scoring stopped"):
            check_ratings(ratings, settings)
    else:
        assert check_ratings(ratings, settings) == gap


def test_a_club_whose_time_ran_out_is_not_named_twice(settings) -> None:  # noqa: F811
    ratings = [("area-1", LOW), ("area-1", Rating(cause="stopped")), ("area-2", Rating(cause="budget"))]
    assert check_ratings(ratings, settings, ends=("budget", "stopped")) is None


def test_a_club_without_a_rating_goes_on_when_the_share_allows_it(settings) -> None:  # noqa: F811
    ratings = [("area-1", Rating(cause="refused")), ("area-2", Rating(cause="timeout"))]
    with pytest.raises(UnusableAnswersError, match=r"none of the claims of the club \(2\) has a rating: refused: 1, timeout: 1"
                                                   r".*restart asks only about the open claims.*max_unusable_share = 1\.0"):
        check_ratings(ratings, settings)
    settings = replace(settings, first_check=replace(settings.first_check, max_unusable_share=1.0))
    assert check_ratings(ratings, settings) == UNRATED.format(2, "refused: 1, timeout: 1")


def test_no_model_for_the_reachability_question_stops_the_job(club, tmp_path) -> None:
    model = Model()
    outage = LeadCheckOutageError("no model answers")
    with pytest.raises(LeadCheckOutageError, match="no model answers"):
        _verify(club, model, gate(tmp_path / "gate", PathJudge({}, *[outage] * 5), pause=lambda _seconds: None))
    assert model.verified == []


def test_a_claim_raised_in_two_areas_goes_on_if_one_of_them_does(club, tmp_path, settings) -> None:  # noqa: F811
    props = [replace(club["prop"], proposition_id=name, area_id=name) for name in ("dead", "open", "dead-too")]
    places = [ClaimPlaces(affected=(IssueLocation(f"src/{name}.cpp", 1, 1),)) for name in ("dead", "open", "dead-too")]
    judge = PathJudge({"src/dead.cpp": "not_reachable", "src/dead-too.cpp": "not_reachable"})

    def outcomes(count: int, root: Path) -> list[str]:
        return [record.outcome for record in gate_propositions(
            gate(root, judge, vetting=EVERY_SEVERITY), props[::count], places=places[::count],
            context=_context(root, settings, Model()), settings=settings, open_sources=None, slots=2)]

    assert outcomes(1, tmp_path / "all") == ["passed"] * 3
    assert outcomes(2, tmp_path / "dead") == ["not_reachable"] * 2


def test_the_club_stops_asking_about_reachability_when_its_time_is_over(club, tmp_path, settings) -> None:  # noqa: F811
    judge, model = StopJudge(), Model()
    record = _gated(tmp_path, settings, model, ClaimPlaces(affected=(IssueLocation(WORKER, 1, 1),)), {WORKER: WORKER_LINES},
                    club["prop"], judge, stop=lambda: bool(model.rated))
    assert judge.stops == [True] and len(model.rated) == 1
    assert record.rating.rated and record.goes_on and record.reachability.state == "unknown"


@pytest.mark.parametrize("low", ["first", "second"])
def test_a_low_rating_in_one_area_never_hides_the_same_claim_in_another(club, tmp_path, settings, low) -> None:  # noqa: F811
    props = [replace(club["prop"], proposition_id=name, area_id=name) for name in ("first", "second")]
    records = gate_propositions(
        gate(tmp_path, PathJudge({})), props, places=[ClaimPlaces()] * 2, settings=settings, open_sources=None, slots=2,
        context=_context(tmp_path, settings, Model("no level")), ratings={low: Rating(floor="low", ceiling="low")})

    assert [record.outcome for record in records] == ["not_scored"] * 2


@pytest.mark.parametrize("places", [
    ClaimPlaces(affected=(IssueLocation(LONG, FLAW, FLAW),)),
    ClaimPlaces(affected=(IssueLocation(LONG, 1, 900),)),
    ClaimPlaces(affected=(IssueLocation(LONG, 1, 1),)),              # the index often has only the first line
    ClaimPlaces(affected=(IssueLocation(LONG, 1, 1),), evidence=(IssueLocation(LONG, FLAW, FLAW),)),
])
def test_a_flaw_deep_in_a_long_function_is_shown(club, tmp_path, settings, places) -> None:  # noqa: F811
    model = Model("low", cite="copy(")
    record = _gated(tmp_path, settings, model, places, {LONG: _long()}, club["prop"])

    size = settings.reach_judgments.max_function_lines
    assert [(row["lines"], row["shows"], row["partial"]) for row in model.sources] == [
        (f"1-{size}", "part 1 of 3", True), (f"{size + 1}-{2 * size}", "part 2 of 3", True),
        (f"{2 * size + 1}-900", "part 3 of 3", True)]
    assert (record.outcome, record.rating.lines) == ("below_severity", (f"{LONG}:{FLAW}",))


def test_a_long_line_of_a_claimed_function_is_shown_to_its_end(club, tmp_path, settings) -> None:  # noqa: F811
    line = "    int size = " + "part + " * 60 + "rest; copy(buffer, packet, size);"
    model = Model("low", cite="copy(buffer")
    record = _gated(tmp_path, settings, model, ClaimPlaces((IssueLocation(WORKER, 2, 2),)),
                    {WORKER: ["int run(char* packet) {", line, "}"]}, club["prop"])

    assert model.sources[0]["text"][1] == f"2| {line}" and record.outcome == "below_severity"


def test_the_function_that_holds_the_evidence_is_shown_too(club, tmp_path, settings) -> None:  # noqa: F811
    model = Model()
    _gated(tmp_path, settings, model, ClaimPlaces(
        affected=(IssueLocation(WORKER, 4, 4),),
        evidence=(IssueLocation(WORKER, 5, 6), IssueLocation(LONG, FLAW, FLAW), IssueLocation("src/gone.cpp", 3, 3))),
        {WORKER: WORKER_LINES, LONG: _long(700)}, club["prop"])

    assert [(row["path"], row["lines"]) for row in model.sources] == [
        (LONG, "1-400"), (LONG, "401-700"), (WORKER, "4-6")]         # each once, whole


@pytest.mark.parametrize(("evidence", "shown", "outcome"), [
    ((IssueLocation(LONG, FLAW, FLAW),), ["401-800"], "below_severity"),             # the part with the evidence stays
    ((), [], "not_scored"),                                                          # no part can stand for the rest
    ((IssueLocation(LONG, 1, 1),), [], "not_scored"),                                # neither can the first line
])
def test_a_function_too_long_for_a_request_is_never_judged_by_its_start(
        club, tmp_path, settings, evidence, shown, outcome) -> None:  # noqa: F811
    model = Model("low")
    record = _gated(tmp_path, settings, model, ClaimPlaces(affected=(IssueLocation(LONG, 1, 2),), evidence=evidence),
                    {LONG: _long(9000, "    filler(value_{n}, value_{n}, value_{n}, value_{n});")}, club["prop"])

    assert [row["lines"] for row in model.sources] == shown
    assert record.outcome == outcome


@pytest.mark.parametrize(("severity", "outcome"), [("high", "passed"), ("low", "not_scored")])
def test_a_claim_without_a_place_goes_on_only_if_it_is_rated_severe(club, tmp_path, settings, severity, outcome) -> None:  # noqa: F811
    record = _gated(tmp_path, settings, Model(severity), ClaimPlaces(), {}, club["prop"])
    assert (record.outcome, record.locations) == (outcome, ())


SECRET = {"cwe_id": "CWE-200", "security_predicate": SecurityPredicate.INFO_DISCLOSURE,
          "neutral_predicate": "run_worker_cmd writes the admin password to the log."}


@pytest.mark.parametrize(("change", "outcome"), [
    ({}, "passed"),                                                                  # a secret, whatever its weakness type
    ({"neutral_predicate": "run_worker_cmd writes the queue length to the log."}, "not_scored"),
    ({"cwe_id": "CWE-78", "security_predicate": SecurityPredicate.COMMAND_INJECTION}, "not_scored"),
])
def test_a_secret_that_nobody_could_score_goes_on_and_is_marked(club, tmp_path, settings, change, outcome) -> None:  # noqa: F811
    record = _gated(tmp_path, settings, Model("low"), ClaimPlaces(), {}, replace(club["prop"], **{**SECRET, **change}))
    assert (record.outcome, record.rating.rated, record.rating.goes_on) == (outcome, False, outcome == "passed")


def test_a_rated_claim_about_a_secret_is_still_checked_for_reachability(club, tmp_path, settings) -> None:  # noqa: F811
    record = _gated(tmp_path, settings, Model("high"), ClaimPlaces((IssueLocation(WORKER, 5, 5),)), {WORKER: WORKER_LINES},
                    replace(club["prop"], **SECRET), PathJudge({WORKER: "not_reachable"}))
    assert (record.outcome, record.rating.rated) == ("not_reachable", True)


LOW = Rating(floor="low", ceiling="low", model="m", reason="As shown.")


def _published_rating(club: dict[str, Any], rating: Rating, **scored: Any) -> None:
    prop = club["prop"]
    _publish_club_handoff(
        club["run_root"], target_snapshot=SNAPSHOT, manifest_sha=club["scope"].manifest_sha256,
        prod_pairs=(("job_target_catalog", "source"), ("job_code_graph_index", "graph")), propositions=[prop],
        board_items=[{"area_id": prop.area_id, "component_id": "component:worker", "source_paths": [WORKER],
                      "entity_ids": sorted({*prop.affected_entities, *prop.admitted_evidence_ids})}],
        issue_decisions={prop.proposition_id: {
            "outcome": "", "label": "", "rating": rating.view(), "reachability": None, **scored}})


def _asked_again(club: dict[str, Any]) -> dict[str, int]:
    """What the review's result and its run log say about ratings of the club that it didn't take over."""
    folder = club["unit"].job.output_dir(INDEPENDENT_CLUB_VERIFICATION)
    result, report = (json.loads((Path(folder) / name).read_text(encoding="utf-8"))
                      for name in ("preverified-propositions.json", "report.json"))
    named = result.get("ratings_asked_again")
    assert report.get("ratings_asked_again") == named
    log = Path(club["unit"].job.attempt_root) / "events.jsonl"
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    logged = [row for row in rows if row["event"] == "INFERENCE_REVIEW_CLUB_RATINGS_ASKED_AGAIN"]
    assert len(logged) == (named is not None)
    return named or {}


@pytest.mark.parametrize(("rating", "asked"), [
    (LOW, 0),
    (Rating(cause="budget"), 2),          # the club had no budget left for it: asked now, and once more because it is low
])
def test_a_rating_that_the_club_published_is_not_paid_for_again(club, tmp_path, rating, asked) -> None:
    model, issue_gate = Model("low", cite="exec_shell_sink"), gate(tmp_path / "gate", PathJudge({}))
    _published_rating(club, rating, scored_with=scored_with(club["settings"], issue_gate.vetting, REPO_ROOT))
    _verified, report = _verify(club, model, issue_gate)

    assert (len(model.rated), model.verified, _asked_again(club)) == (asked, [], {})
    assert [row["outcome"] for row in report["not_vetted"]] == ["below_severity"]


@pytest.mark.parametrize(("changed", "why"), [
    (None, "not recorded"),                                                          # by a club that didn't record it yet
    ({"models": [{"provider": "copilot", "model": "another"}]}, "models"),
    ({"prompt_sha256": "0" * 64}, "prompt_sha256"),
    ({"severities": ["critical"]}, "severities"),
    ({"severities": ["critical"], "max_function_lines": 5}, "max_function_lines, severities"),
])
def test_a_club_rating_that_came_about_in_another_way_is_asked_again_and_named(club, tmp_path, changed, why) -> None:
    model, issue_gate = Model("high"), gate(tmp_path / "gate", PathJudge({}))
    origin = scored_with(club["settings"], issue_gate.vetting, REPO_ROOT)
    _published_rating(club, LOW, **({} if changed is None else {"scored_with": {**origin, **changed}}))
    _verify(club, model, issue_gate)

    assert (len(model.rated), model.verified) == (1, [club["prop"].proposition_id])  # the old rating would have set it aside
    assert _asked_again(club) == {why: 1}


def test_ratings_that_decide_nothing_are_not_asked_again(club, tmp_path) -> None:
    model = Model()
    _published_rating(club, LOW)
    _verify(club, model, gate(tmp_path / "gate", PathJudge({}), vetting=EVERY_SEVERITY))
    assert (model.rated, model.verified, _asked_again(club)) == ([], [club["prop"].proposition_id], {})


def test_the_status_command_names_what_was_not_vetted() -> None:
    row = {"proposition_id": "p1", "claim_id": "c1", "not_vetted": True, "verifier_ran": False, "reason": "not vetted: low"}
    rows, summary = _enrich_propositions(
        [{"proposition_id": "p1", "claim_id": "c1"}, {"proposition_id": "p2", "claim_id": "c2"}],
        area_teams={}, challenge_teams={},
        downstream={"available": True, "by_proposition": {"p1": row}, "by_claim": {"c1": row}})

    assert rows[0]["downstream_verification"]["status"] == "not_vetted"
    assert (summary["propositions_not_vetted"], summary["propositions_verifier_not_run"]) == (1, 1)
