"""Hunt claims are gated between discovery and vetting: what is set aside costs no further call and stays accounted."""
from __future__ import annotations

import contextlib
import json
import threading
from collections import Counter
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import VettingSettings
from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.inference import ModelResult
from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.jobs.job_inference_security_review.teams import run_lane
from appsec_review.machine_faults import MachineFault
from appsec_review.retrieval import RetrievalGap
from appsec_review.review import claim_gate
from appsec_review.review.cited_code import Cited, CitedCode
from appsec_review.review.issue_scores import SCORED, UNSCORED, PreVettingScore
from appsec_review.review.issue_stream import IssueGateWriter, Rating, merge_records, read_records
from appsec_review.review.lead_first_check import LeadCheckOutageError, UnusableAnswersError
from appsec_review.review.ledger import merge_shards, project
from appsec_review.review.models import Lane, Role
from appsec_review.runtime.work_accounting import unfinished_gap
from tests.config_support import toml_document
from tests.issue_stream_support import gate_record
from tests.unit.review.test_issue_gate import Judge, gate
from tests.unit.review.test_streaming_teams_reanalysis import (  # noqa: F401 - pytest fixtures
    TURN_SCHEMA, _build_ctx, _configure_settings, _fast_unit_fsync, _find_label_in_view, _make_hunt_work,
    multi_hop_fixture, shared_review_assets,
)

EVERY_SEVERITY = VettingSettings(severities=("critical", "high", "medium", "low", "info"))
VETTING_ROLES = {Role.BLUE_TEAM_REFUTER.value, Role.INDEPENDENT_VERIFIER.value, Role.ADJUDICATION_JUDGE.value}
SQL, ISOLATED = "src/auth_router.cpp", "src/isolated_svc.cpp"  # Where the two claims are placed.
FUNCTIONS = {"sql": "exec_raw_sql", "isolated": "isolated_parse"}


class PathJudge(Judge):
    """Decides by file: ``PathJudge({"src/a.cpp": "not_reachable"})``; other files stay unknown."""

    def __init__(self, states: Mapping[str, str], *summaries: Any) -> None:
        super().__init__(*summaries)
        self.places = states
        self.where: list[tuple[str, int]] = []

    def __call__(self, stores, items, output: Path, *, free: bool = False) -> dict:
        self.where += [(item.get("path"), item.get("line")) for item in items]
        return super().__call__(stores, [
            {**item, "path": f"{self.places.get(item.get('path'), 'elsewhere')}.c"} for item in items], output)


class Model:
    """Each hunter claims its package's function once; the claim is refuted by nobody and verified."""

    def __init__(self, ids: Mapping[str, str]) -> None:
        self.ids, self.roles = ids, Counter()

    def __call__(self, request, *, timeout_seconds: int) -> ModelResult:
        self.roles[request.role] += 1
        return ModelResult(proposal={"schema": TURN_SCHEMA, **self._answer(request)}, input_tokens=10, output_tokens=5)

    def _answer(self, request) -> dict[str, Any]:
        given = request.task_input["input"]
        if request.role == Role.HYPOTHESIS_HUNTER.value:
            name = FUNCTIONS["sql" if "exec_raw_sql" in json.dumps(given["package"]) else "isolated"]
            label = _find_label_in_view(given["package"], name) or "F1"
            return _final({"claims": [{
                "id": "c1", "leads": [], "cwe": "CWE-89", "security_predicate": "sql_injection",
                "statement": f"{name} passes untrusted text on.", "affected": [label],
                "support": {part: [label] for part in PREDICATES}}]})
        if request.role == Role.BLUE_TEAM_REFUTER.value:
            return _final({"stance": "unresolved", "why": "No guard found."})
        if request.role == Role.INDEPENDENT_VERIFIER.value:
            if not request.transcript:
                return {"action": "retrieve", "requests": [
                    {"tool": "find", "parameters": {"identity": self.ids[name]}} for name in ("sym_sink", "entry_router")]}
            label = given["claim"]["hypothesis"]["affected_labels"][0]
            return _final({"disposition": "confirmed", "why": "Checked.", "per_predicate": {
                part: {"stance": "supports", "cites": [label], "why": "Checked."} for part in PREDICATES}})
        side = next(letter for letter, row in given["sides"].items() if row["stance"] == "supports")
        return _final({"verdict": side, "per_predicate": {}, "reason": "Supported."})


PREDICATES = ("affected_construct", "attacker_input_control", "source_to_sink_reachability", "missing_or_ineffective_guard")


def _final(result: Mapping[str, Any]) -> dict[str, Any]:
    return {"action": "final", "result": dict(result)}


class Review:
    """Two hunt packages with one claim each, placed at ``SQL`` and ``ISOLATED``."""

    def __init__(self, root: Path, fixture: Mapping[str, Any], assets: Mapping[str, Any], *, model: Any = None,
                 hunters: int = 1) -> None:
        ids = fixture["ids"]
        self.root, self.model = root, model or Model(ids)
        self.context = _build_ctx(root, fixture, assets, _configure_settings(
            assets["base_settings"], red_per_team=hunters), self.model)
        self.packages = [
            _make_hunt_work(fixture, "hunt_pkg-sql", rel_path="src/sql_sink.cpp", fn_id=ids["sym_sink"], fn_name=FUNCTIONS["sql"],
                            entry_id=ids["entry_router"], rank_idx=0),
            _make_hunt_work(fixture, "hunt_pkg-isolated", rel_path=ISOLATED, fn_id=ids["sym_isolated"],
                            fn_name=FUNCTIONS["isolated"], entry_id=ids["entry_isolated"], rank_idx=1)]
        self.ledger = root / "ledger.jsonl"

    def run(self, issue_gate=None) -> dict[str, Any]:
        self.context.issue_gate = issue_gate
        return run_lane(self.context, Lane.HUNT, self.packages, other_lane_count=0, ledger_path=self.ledger,
                        stream="hunt_review.teams", signal_dir=self.root / "signals")

    def vetted(self) -> set[str]:
        packages = {event.package_id for event in self.context._last_stage_transitions
                    if event.stage in ("claim_admitted", "verify_refute_completed", "judge_completed")}
        assert self.model.roles[Role.ADJUDICATION_JUDGE] == len(packages)
        return packages

    @staticmethod
    def decisions(document: Mapping[str, Any]) -> dict[str, list[tuple[str, str]]]:
        return {package: [(row["decision"], row["reason"]) for row in rows]
                for package, rows in document["triage"].items()}

    def stages(self, package: str) -> list[str]:
        return [event.stage for event in self.context._last_stage_transitions if event.package_id == package]


@pytest.fixture
def review(tmp_path, multi_hop_fixture, shared_review_assets) -> Review:  # noqa: F811
    return Review(tmp_path, multi_hop_fixture, shared_review_assets)


@pytest.mark.parametrize("state", ["not_reachable", "set_aside_by_model"])
def test_a_claim_nothing_leads_to_is_never_vetted_and_stays_accounted(review, state) -> None:
    judge = PathJudge({ISOLATED: state, SQL: "reachable"})
    issue_gate = gate(review.root / "attempt", judge, vetting=EVERY_SEVERITY)
    document = review.run(issue_gate)

    assert sorted(path for path, _line in judge.where) == [SQL, ISOLATED]
    assert document["counts"]["claims"] == 1
    assert review.model.roles[Role.HYPOTHESIS_HUNTER] == 2
    assert review.vetted() == {"hunt_pkg-sql"}
    assert "claim_admitted" in review.stages("hunt_pkg-sql")
    assert "claim_admitted" not in review.stages("hunt_pkg-isolated")
    assert "red_cell_completed" in review.stages("hunt_pkg-isolated")

    claims = project(merge_shards([review.ledger]).events).claims
    assert len(claims) == 1
    out = review.root / "out"
    merge_records(review.root / "attempt", out, vetting=EVERY_SEVERITY)
    records = read_records(out / "records.jsonl")
    assert {record.package_id: record.outcome.value for record in records} == {
        "hunt_pkg-sql": "passed", "hunt_pkg-isolated": state}
    decisions = review.decisions(document)
    assert decisions["hunt_pkg-isolated"] == [("set_aside", state)]
    assert [decision for decision, _reason in decisions["hunt_pkg-sql"]] == ["admitted"]


def test_without_a_gate_every_claim_is_vetted(review) -> None:
    document = review.run()
    assert document["counts"]["claims"] == 2
    assert review.vetted() == {"hunt_pkg-sql", "hunt_pkg-isolated"}
    assert {decision for rows in review.decisions(document).values() for decision, _reason in rows} == {"admitted"}


def test_a_claim_rated_below_the_setting_is_not_asked_about(review, monkeypatch) -> None:
    ratings = {"sql_injection": ("low", "medium")}
    seen = []

    def score(context, settings, *, issues, lane, scope_id, **_options):
        seen.append((scope_id, lane, [issue.locations[0].path for issue in issues]))
        floor, ceiling = ratings["sql_injection"] if scope_id == "hunt_pkg-sql" else ("high", "critical")
        return {issue.issue_id: PreVettingScore(issue.issue_id, SCORED, floor, ceiling, "m", "because") for issue in issues}

    monkeypatch.setattr(claim_gate, "score_issues", score)
    judge = PathJudge({ISOLATED: "reachable", SQL: "reachable"})
    document = review.run(gate(review.root / "attempt", judge))
    assert sorted(seen) == [("hunt_pkg-isolated", Lane.HUNT, [ISOLATED]), ("hunt_pkg-sql", Lane.HUNT, [SQL])]
    assert [path for path, _line in judge.where] == [ISOLATED]
    assert document["counts"]["claims"] == 1
    assert review.vetted() == {"hunt_pkg-isolated"}
    assert review.decisions(document)["hunt_pkg-sql"] == [("set_aside", "below_severity")]


@pytest.mark.parametrize(("lines", "outcome"), [((f"{SQL}:1",), "passed"), ((), "not_reachable"), ((f"{ISOLATED}:1",), "not_reachable")])
def test_a_claim_about_the_wrong_function_is_judged_where_its_rating_points(review, monkeypatch, lines, outcome) -> None:
    def score(_context, _settings, *, issues, **_options):
        return {issue.issue_id: PreVettingScore(issue.issue_id, SCORED, "high", "high", "m", "because", lines) for issue in issues}

    monkeypatch.setattr(claim_gate, "score_issues", score)
    judge = PathJudge({ISOLATED: "not_reachable", SQL: "reachable"})
    review.run(gate(review.root / "attempt", judge,
                    cited_code=lambda path, line, _last=None: Cited((CitedCode(line, (1, 999), path),))))
    merge_records(review.root / "attempt", review.root / "out", vetting=VettingSettings())
    record, = (each for each in read_records(review.root / "out" / "records.jsonl") if each.package_id == "hunt_pkg-isolated")
    assert record.outcome == outcome
    assert (SQL in {place["path"] for place in record.places}) is (outcome == "passed")


def test_a_fault_of_the_machine_while_a_claims_place_is_looked_up_is_no_missing_place(review, monkeypatch) -> None:
    def find(**_options):
        raise ValueError("the search failed") from MemoryError("no room")

    monkeypatch.setattr(review.context.core, "find", find)
    for look_up in (review.context.location, review.context.entity_name):
        with pytest.raises(MachineFault):
            look_up("asr:symbol:never-asked-before")


def test_a_claim_without_a_valid_score_waits(review, monkeypatch) -> None:
    def score(_context, _settings, *, issues, scope_id, **_options):
        rated = scope_id != "hunt_pkg-sql"
        return {issue.issue_id: PreVettingScore(issue.issue_id, SCORED, "high", "high", "m", "because") if rated else
                PreVettingScore(issue.issue_id, UNSCORED, None, None, None, "no valid answer", cause="refused")
                for issue in issues}

    monkeypatch.setattr(claim_gate, "score_issues", score)
    judge = PathJudge({ISOLATED: "reachable", SQL: "reachable"})
    document = review.run(gate(review.root / "attempt", judge))
    assert [path for path, _line in judge.where] == [ISOLATED]
    assert document["counts"]["claims"] == 1 and review.vetted() == {"hunt_pkg-isolated"}
    assert review.decisions(document)["hunt_pkg-sql"] == [("set_aside", "not_scored")]


def test_too_many_claims_without_a_score_stop_the_lane(review, monkeypatch) -> None:
    def score(*_args, **_options):
        raise UnusableAnswersError("scoring stopped")

    monkeypatch.setattr(claim_gate, "score_issues", score)
    with pytest.raises(UnusableAnswersError, match="scoring stopped"):
        review.run(gate(review.root / "attempt", PathJudge({})))
    assert not VETTING_ROLES & set(review.model.roles)


def test_too_many_claims_of_both_lanes_together_without_a_usable_answer_stop_the_job(tmp_path) -> None:
    root = Path(__file__).resolve().parents[3]
    limited = parse_inference_review_settings(
        toml_document(root / "appsec-review.toml")["jobs"]["job_inference_security_review"]["settings"])
    unlimited = replace(limited, first_check=replace(limited.first_check, max_unusable_share=1.0))

    def attempt(name: str, *lanes: str, cause: str = "refused", unrated: int = 6, issues: int = 20) -> Path:
        for lane in lanes:
            writer = IssueGateWriter(tmp_path / name, lane)
            for number in range(issues):
                writer.add(gate_record(f"{lane}-{number}", lane=lane, rating=Rating(cause=cause) if number < unrated
                                       else Rating("high", "high")))
        return tmp_path / name

    refused = attempt("refused", "lead", "hunt")
    attempt("refused", "club", unrated=0, issues=100)       # another job's claims, which would make the share small enough
    with pytest.raises(UnusableAnswersError, match="scoring stopped: 12 of 40 claims have no usable answer"):
        claim_gate.check_lanes(refused, limited, VettingSettings())

    claim_gate.check_lanes(refused, unlimited, VettingSettings())
    claim_gate.check_lanes(refused, limited, EVERY_SEVERITY)
    assert claim_gate.check_lanes(attempt("one-lane", "lead"), limited, VettingSettings()) == (None, [
        f"claim_scoring_unrated: 6 of 20 claims about leads have no rating: refused: 6. {HELD}"])
    claim_gate.check_lanes(attempt("budget", "lead", "hunt", cause="budget"), limited, VettingSettings())
    claim_gate.check_lanes(tmp_path / "no-claims", limited, VettingSettings())


HELD = "Those that are held as not scored were not vetted"


def _claims(root: Path, **lanes: Mapping[str | None, int]) -> Path:
    for lane, causes in lanes.items():
        writer = IssueGateWriter(root, lane)
        for number, cause in enumerate(cause for cause, count in causes.items() for _ in range(count)):
            writer.add(gate_record(f"{lane}-{number}", lane=lane, package_id=f"{lane}-package-{number}",
                                   rating=Rating(cause=cause) if cause else Rating("high", "high")))
    return root


@pytest.mark.parametrize("lane", ["lead", "hunt"])
def test_a_lane_whose_few_claims_have_no_rating_stops_or_says_so(lane, tmp_path) -> None:
    root = Path(__file__).resolve().parents[3]
    limited = parse_inference_review_settings(
        toml_document(root / "appsec-review.toml")["jobs"]["job_inference_security_review"]["settings"])
    unlimited = replace(limited, first_check=replace(limited.first_check, max_unusable_share=1.0))
    other = "hunt" if lane == "lead" else "lead"
    name = {"lead": "claims about leads", "hunt": "claims of the hunt"}[lane]

    def gaps(folder: str, settings: Any, **lanes: Mapping[str | None, int]) -> list[str]:
        accounting, found = claim_gate.check_lanes(_claims(tmp_path / folder, **lanes), settings, VettingSettings())
        assert accounting is None
        return found

    def text(said: str) -> str:
        return f"claim_scoring_unrated: {said}. {HELD}"

    refused = text(f"none of the {name} (3) has a rating: refused: 3")
    beside = {"lead": "claims about leads", "hunt": "claims of the hunt"}[other]
    assert gaps("refused", limited, **{lane: {"refused": 3}}) == [refused]
    assert sorted(gaps("beside", limited, **{lane: {"refused": 3}, other: {None: 2, "timeout": 1}})) == [
        text(f"1 of 3 {beside} has no rating: timeout: 1"), refused]
    assert gaps("undecided", limited, **{lane: {"undecided": 3}}) == [
        text(f"none of the {name} (3) has a rating: undecided: 3")]
    assert gaps("some", limited, **{lane: {None: 1, "timeout": 2}}) == [text(f"2 of 3 {name} have no rating: timeout: 2")]
    assert gaps("rated", limited, **{lane: {None: 3}}) == []
    for folder, others in (("mixed", {}), ("mixed-beside", {other: {None: 40}})):
        mixed = {lane: {"refused": 2, "timeout": 1}, **others}
        with pytest.raises(UnusableAnswersError, match=rf"none of the {name} \(3\) has a rating: refused: 2, timeout: 1.*"
                                                       r"restart asks only about the open claims.*max_unusable_share = 1\.0"):
            gaps(folder, limited, **mixed)
        without, = gaps(f"{folder}-unlimited", unlimited, **mixed)
        assert without.startswith(f"claim_scoring_unrated: none of the {name} (3) has a rating: refused: 2, timeout: 1.")


@pytest.mark.parametrize("cause", [
    "undecided", "no_source_line", "source_unreadable", "no_usable_cvss", "timeout", "something new"])
def test_a_lane_that_misses_some_ratings_says_so_for_every_cause(cause, tmp_path) -> None:
    settings = parse_inference_review_settings(toml_document(Path(__file__).resolve().parents[3] / "appsec-review.toml")[
        "jobs"]["job_inference_security_review"]["settings"])
    _claims(tmp_path, lead={None: 5, cause: 4}, hunt={None: 1, "budget": 1})
    accounting, gaps = claim_gate.check_lanes(tmp_path, settings, VettingSettings())
    assert gaps == [f"claim_scoring_unrated: 4 of 9 claims about leads have no rating: {cause}: 4. {HELD}"]
    assert accounting["waiting"] == 1                   # the budget has a gap of its own, so the hunt isn't named twice


def test_one_package_without_a_usable_answer_stops_a_review_only_if_it_is_the_only_one(tmp_path) -> None:
    root = Path(__file__).resolve().parents[3]
    settings = parse_inference_review_settings(
        toml_document(root / "appsec-review.toml")["jobs"]["job_inference_security_review"]["settings"])

    def attempt(name: str, *packages: tuple[int, int]) -> Path:
        writer = IssueGateWriter(tmp_path / name, "hunt")
        for package, (refused, claims) in enumerate(packages):
            for number in range(claims):
                writer.add(gate_record(f"{package}-{number}", lane="hunt", package_id=f"package-{package}",
                                       rating=Rating(cause="refused") if number < refused else Rating("high", "high")))
        return tmp_path / name

    claim_gate.check_lanes(attempt("one-odd", (30, 30), (1, 20), (1, 20), (0, 20)), settings, VettingSettings())
    for name, packages in (("only-one", [(30, 30)]), ("several", [(30, 30), (3, 20), (3, 20), (0, 5)])):
        with pytest.raises(UnusableAnswersError, match="scoring stopped"):
            claim_gate.check_lanes(attempt(name, *packages), settings, VettingSettings())


def test_a_budget_that_ends_before_every_claim_has_a_score_is_named(tmp_path) -> None:
    root = Path(__file__).resolve().parents[3]
    settings = parse_inference_review_settings(
        toml_document(root / "appsec-review.toml")["jobs"]["job_inference_security_review"]["settings"])
    causes = ["budget", "stopped", *["refused"] * 2, *["timeout"] * 2, *["missing_item"] * 2]

    def accounting(name: str, vetting: VettingSettings = VettingSettings()) -> dict[str, Any] | None:
        return claim_gate.check_lanes(tmp_path / name, settings, vetting)[0]

    for name, left in (("ended", causes), ("lasted", causes[1:])):
        writers = [IssueGateWriter(tmp_path / name, lane) for lane in ("lead", "hunt")]
        for number, cause in enumerate([*left, *[None] * 80]):
            writers[number % 2].add(gate_record(
                f"claim-{number}", lane=writers[number % 2].lane,
                rating=Rating(cause=cause) if cause else Rating("high", "high")))

    ended = accounting("ended")
    assert (ended["total"], ended["done"], ended["failed"], ended["waiting"]) == (88, 80, 6, 2)
    assert unfinished_gap(ended).startswith("claim_scoring_unfinished: 6 failed and 2 waiting of 88: ")
    assert "the review's call budget is used up (1)" in unfinished_gap(ended)
    assert accounting("lasted") is None                         # what the models left open has a limit of its own
    assert accounting("ended", EVERY_SEVERITY) is None          # no score is needed


@pytest.mark.parametrize(("family", "goes_on"), [("secret", True), ("source_sast", False)])
def test_a_claim_about_a_secret_scanners_finding_stays_a_secret_whatever_its_type(tmp_path, family, goes_on) -> None:
    key = "asr:tool_observation:" + "a" * 64
    view = {"lane": "lead", "source": [], "leads": [
        {"ref": key, "family": family, "severity": "high"},
        {"ref": "asr:tool_observation:" + "b" * 64, "family": "source_sast", "severity": "high"}]}
    context = SimpleNamespace(package_view=lambda _work: SimpleNamespace(document=view),
                              location=lambda _entity: {"path": "src/dead.cpp", "start_line": 3})
    claim = SimpleNamespace(claim_id="claim", weakness_cwe="CWE-200", statement="The token is in the source.",
                            security_predicate="info_disclosure", affected_entities=(key,))
    record = claim_gate.gate_claims(
        gate(tmp_path, judge := PathJudge({"src/dead.cpp": "not_reachable"}), vetting=EVERY_SEVERITY), context,
        SimpleNamespace(package_id="pkg", lane=Lane.LEAD), [(claim, [])])["claim"]
    assert (record.goes_on, record.leads, bool(judge.where)) == (goes_on, (key,), not goes_on)


@pytest.mark.parametrize(("lead", "outcome"), [
    ({"family": "secret"}, "passed"), ({"admission": ["kev_listed"]}, "passed"), ({}, "not_scored"),
], ids=["secret", "exploited", "ordinary"])
def test_a_claim_without_a_score_goes_on_only_if_its_lead_is_a_secret_or_known_to_be_exploited(
        tmp_path, monkeypatch, lead, outcome) -> None:
    key = "asr:tool_observation:" + "a" * 64
    view = {"lane": "lead", "source": [], "leads": [{"ref": key, "family": "source_sast", "severity": "high", **lead}]}
    context = SimpleNamespace(package_view=lambda _work: SimpleNamespace(document=view), settings=None,
                              location=lambda _entity: {"path": "src/dead.cpp", "start_line": 3})
    claim = SimpleNamespace(claim_id="claim", weakness_cwe="CWE-200", statement="The token is in the source.",
                            security_predicate="info_disclosure", affected_entities=(key,))
    monkeypatch.setattr(claim_gate, "score_issues", lambda *_args, issues, **_options: {
        issue.issue_id: PreVettingScore(issue.issue_id, UNSCORED, None, None, None, "", cause="refused")
        for issue in issues})
    record = claim_gate.gate_claims(gate(tmp_path, PathJudge({})), context,
                                    SimpleNamespace(package_id="pkg", lane=Lane.LEAD), [(claim, [])])["claim"]
    assert (record.outcome, record.rating.rated, record.rating.cause) == (outcome, False, "refused")


class TwoHunters(Model):
    """Both hunters report the same defect, each in its own words and with one of ``predicates``."""

    def __init__(self, ids: Mapping[str, str], predicates: tuple[str, str]) -> None:
        super().__init__(ids)
        self.predicates, self.hunters, self.lock = predicates, {}, threading.Lock()

    def _answer(self, request) -> dict[str, Any]:
        answer = super()._answer(request)
        if request.role == Role.HYPOTHESIS_HUNTER.value:
            with self.lock:
                hunter = self.hunters.setdefault(request.cell_id, len(self.hunters))
            answer["result"]["claims"][0].update(
                cwe="CWE-862", security_predicate=self.predicates[hunter], statement=f"Statement {hunter}.",
                mechanism=f"Mechanism {hunter}.")
        return answer


@pytest.mark.parametrize("predicates", [("authz_bypass", "authz_bypass"), ("authz_bypass", "authn_bypass")])
def test_the_rating_request_does_not_depend_on_which_hunter_answered_first(
        predicates, tmp_path, monkeypatch, multi_hop_fixture, shared_review_assets) -> None:  # noqa: F811
    asked = []

    def score(_context, _settings, *, issues, **_options):
        asked.append(list(issues))
        return {issue.issue_id: PreVettingScore(issue.issue_id, SCORED, "low", "low", "m", "because") for issue in issues}

    monkeypatch.setattr(claim_gate, "score_issues", score)
    model = TwoHunters(multi_hop_fixture["ids"], predicates)
    for name, order in (("first", 1), ("second", -1)):
        review = Review(tmp_path / name, multi_hop_fixture, shared_review_assets, model=model, hunters=2)
        review.context.accepted_cwe_ids = frozenset({"CWE-862"})
        del review.packages[1:]
        monkeypatch.setattr(teams, "as_completed", lambda futures, order=order: list(futures)[::order])
        review.run(gate(review.root / "attempt", PathJudge({})))

    assert len(model.hunters) == 2 and len(asked[0]) == 1
    assert {f"Mechanism: Mechanism {hunter}." for hunter in (0, 1)} == set(asked[0][0].reasoning.splitlines())
    assert asked[0] == asked[1]


def test_an_outage_stops_the_lane_instead_of_vetting_everything(review) -> None:
    judge = PathJudge({}, *[LeadCheckOutageError("no model answers")] * 2)
    with pytest.raises(LeadCheckOutageError, match="no model answers"):
        review.run(gate(review.root / "attempt", judge, vetting=EVERY_SEVERITY))
    assert not VETTING_ROLES & set(review.model.roles)


def test_a_lookup_without_an_answer_in_the_gate_fails_its_package_and_accounts_for_the_claims(review) -> None:
    class Broken:
        vetting, known_callers, known_callees = EVERY_SEVERITY, None, None

        def settle(self, _lane, package_id, issues, **_options):
            if package_id == "hunt_pkg-sql":
                raise RetrievalGap("no answer")
            return gate(review.root / "attempt", PathJudge({ISOLATED: "reachable"}), vetting=EVERY_SEVERITY).settle(
                "hunt", package_id, issues)

    document = review.run(Broken())
    assert document["counts"]["claims"] == 1
    assert review.vetted() == {"hunt_pkg-isolated"}
    assert "claim_admitted" not in review.stages("hunt_pkg-sql")
    assert "claim_admitted" in review.stages("hunt_pkg-isolated")


def test_nothing_is_dispatched_once_the_lane_was_aborted(review) -> None:
    class Aborting:
        vetting = EVERY_SEVERITY

        def settle(self, _lane, package_id, issues, **_options):
            teams._mark_aborted(review.context)
            return gate(review.root / "attempt", PathJudge({}), vetting=EVERY_SEVERITY).settle("hunt", package_id, issues)

    review.run(Aborting())
    assert not VETTING_ROLES & set(review.model.roles)


def test_packages_that_wait_at_the_gate_take_no_thread_from_discovery(monkeypatch) -> None:
    packages = 12
    found, seen, all_found = [], [], threading.Event()

    def discover(_coord, package, _handle) -> bool:
        found.append(package.name)
        if len(found) == packages:
            all_found.set()
        return True

    monkeypatch.setattr(teams, "model_slots", lambda _live, _waiting: 2)
    monkeypatch.setattr(teams, "_lane_worker_pools", lambda *_args, **_options: contextlib.nullcontext())
    monkeypatch.setattr(teams, "_discover_package", discover)
    monkeypatch.setattr(teams, "_gate_package_claims", lambda _coord, package, _handle: seen.append(all_found.wait(2)))
    monkeypatch.setattr(teams, "_note_package_settled", lambda _coord, _package: None)
    monkeypatch.setattr(teams, "_release_settled_package", lambda _package: None)
    context = SimpleNamespace(issue_gate=object())
    states = [SimpleNamespace(name=n, ctx=context, lock=threading.Lock(), discovery_finished=False) for n in range(packages)]
    teams._run_packages_open(context, Lane.HUNT, SimpleNamespace(spool=None), states, None)
    assert sorted(found) == list(range(packages))
    assert seen == [True] * packages
    assert all(package.discovery_finished for package in states)
