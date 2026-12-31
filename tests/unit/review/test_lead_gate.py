"""The gate for scanner leads: what the first check keeps must also be reachable to get a package."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace

import pytest

from appsec_review.config import VettingSettings
from appsec_review.config.vetting import SEVERITY_LEVELS
from appsec_review.review.cited_code import Cited, CitedCode
from appsec_review.review.issue_stream import KEPT_FOR_TYPE, read_records
from appsec_review.review.lead_families import FIRST_CHECK_RESIDUALS
from appsec_review.review.lead_first_check import (
    FirstCheckAccountingError, LeadCheckOutageError, check_accounting, first_check_gaps, first_check_states,
)
from appsec_review.review.lead_gate import gate_leads
from appsec_review.review.packages import PackageSettings, admission_reasons
from appsec_review.runtime.oom_guard import is_fail_closed_exception
from tests.unit.review.test_issue_gate import GONE, Judge, gate
from tests.unit.review.test_lead_first_check import _lead, _Model, _run, _states

VETTING = VettingSettings()


def _facts(lead):
    return {"statement": lead.message, "rule": lead.rule_id, "family": lead.family}


def _checked(leads, *, answer=lambda *_args: "looks_real", rate=lambda *_args: "high", **options):
    return _run(leads, _Model(answer, rate), vetting=VETTING, **options)


def _gated(root, leads, outcome, judge, *, facts=_facts):
    moved = gate_leads(gate(root, judge, pause=lambda _seconds: None), leads, outcome.document, facts=facts)
    rows, = (root / "issue-gate" / "rows" / "lead").glob("*.jsonl")
    return moved, {record.issue_id: record for record in read_records(rows)}


def test_only_reachable_leads_keep_their_way_to_a_package(tmp_path) -> None:
    leads = [_lead(name, path=f"src/{file}.c") for name, file in (
        ("lead-0", "reachable"), ("lead-1", "not_reachable"), ("lead-2", "set_aside_by_model"), ("lead-3", "elsewhere"),
        ("lead-4", "not_reachable"))]
    outcome = _checked(leads, answer=lambda lead_id, _stage: "does_not_look_real" if lead_id == "lead-4" else "looks_real")
    before = _states(outcome)

    moved, records = _gated(tmp_path, leads, outcome, judge := Judge())

    assert _states(outcome) == {**before, "lead-1": "not_reachable", "lead-2": "set_aside_by_model"}
    assert moved == Counter({"not_reachable": 1, "set_aside_by_model": 1})
    assert outcome.document["counts"]["not_reachable"] == outcome.document["counts"]["set_aside_by_model"] == 1
    assert outcome.document["counts"]["looks_real"] == 2
    check_accounting(outcome.document, [lead.observation_id for lead in leads])
    rows = {row["lead_id"]: row for row in outcome.document["leads"]}
    assert [rows[name].get("first_check_state") for name in ("lead-0", "lead-1", "lead-2")] == [None, "looks_real", "looks_real"]
    # The lead that doesn't look real keeps that reason, and nobody is asked about it.
    assert set(records) == {"lead-0", "lead-1", "lead-2", "lead-3"} and all(record.is_lead for record in records.values())
    assert judge.asked == [["src/elsewhere.c:2", "src/not_reachable.c:2", "src/reachable.c:2", "src/set_aside_by_model.c:2"]]
    assert judge.items[0].items() >= {"statement": "message of lead-3", "rule": "rule.one"}.items()
    assert first_check_states({"first_check": outcome.document}) == _states(outcome)


def test_a_lead_goes_on_if_input_reaches_a_function_that_its_rating_cites(tmp_path) -> None:
    leads = [_lead(name, path="src/not_reachable.c") for name in ("lead-0", "lead-1")]
    outcome = _checked(leads)
    next(row for row in outcome.document["leads"] if row["lead_id"] == "lead-0")["score"]["lines"] = ["src/reachable.c:8"]
    shared = gate(tmp_path, Judge(), pause=lambda _seconds: None,
                  cited_code=lambda path, line, _last=None: Cited((CitedCode(line, (1, 99), path),)))
    assert gate_leads(shared, leads, outcome.document, facts=_facts) == Counter({"not_reachable": 1})
    assert _states(outcome) == {"lead-0": "looks_real", "lead-1": "not_reachable"}


@pytest.mark.parametrize("state", ["not_reachable", "set_aside_by_model"])
def test_a_lead_without_an_input_path_is_never_admitted(tmp_path, state) -> None:
    lead = _lead("lead-0", "critical", path=f"src/{state}.c")
    outcome = _checked([lead], admitted={"lead-0": ("reported_severity",)})
    assert _states(outcome) == {"lead-0": "admitted_rated"}

    _gated(tmp_path, [lead], outcome, Judge())

    settled = replace(lead, first_check=_states(outcome)["lead-0"])
    assert settled.first_check == state and admission_reasons(settled, PackageSettings()) == []
    assert admission_reasons(replace(lead, first_check="admitted_rated"), PackageSettings()) != []
    assert FIRST_CHECK_RESIDUALS[state] in {"first_check_not_reachable", "first_check_no_input_path"}


def test_a_lead_below_the_setting_is_recorded_but_not_asked_about(tmp_path) -> None:
    leads = [_lead("lead-0", path="src/reachable.c"), _lead("lead-1", path="src/reachable.c"),
             _lead("lead-2", path="src/reachable.c")]
    outcome = _checked(leads, rate=lambda lead_id, _request: "high" if lead_id == "lead-1" else "low",
                       admitted={"lead-0": ("reported_severity",), "lead-1": ("reported_severity",), "lead-2": ("exploration_reserve",)})
    assert _states(outcome) == {"lead-0": "rated_below_vetting", "lead-1": "admitted_rated", "lead-2": "admitted_rated"}
    looked_up = []

    moved, records = _gated(tmp_path, leads, outcome, judge := Judge(),
                            facts=lambda lead: looked_up.append(lead.observation_id) or _facts(lead))

    assert not moved and looked_up == ["lead-1", "lead-2"]
    assert {name: record.outcome for name, record in records.items()} == {
        "lead-0": "below_severity", "lead-1": "passed", "lead-2": "passed"}
    assert records["lead-0"].rating.upper == "low" and "first_check_state" not in outcome.document["leads"][0]
    # Another reason than the severity keeps this one in, not its weakness type.
    assert records["lead-2"].rating.upper == "low" and KEPT_FOR_TYPE not in records["lead-2"].marks
    assert len(judge.asked) == 1 and len(judge.asked[0]) == 2


def test_a_lead_that_nobody_could_score_is_held_and_never_packaged(tmp_path) -> None:
    leads = [_lead("lead-0", path="src/reachable.c"), _lead("lead-1", "high", path="src/reachable.c"),
             replace(_lead("lead-2", path="src/elsewhere.c"), advisory={
                 "advisories": [], "summary": {"cve_ids": [], "kev_listed": True, "epss_percentile": None, "max_cvss": None}}),
             _lead("lead-3", path="src/reachable.c")]
    outcome = _checked(leads, answer=lambda lead_id, _stage: "looks_real" if lead_id == "lead-3" else None,
                       admitted={"lead-1": ("reported_severity",), "lead-2": ("kev_listed",)})
    assert _states(outcome) == {
        "lead-0": "unchecked", "lead-1": "admitted_unrated", "lead-2": "admitted_unrated", "lead-3": "looks_real"}

    moved, records = _gated(tmp_path, leads, outcome, judge := Judge())

    held = {"lead-0": "low", "lead-1": "high"}
    assert moved == Counter({"not_scored": 2}) and _states(outcome) == {
        **dict.fromkeys(held, "not_scored"), "lead-2": "admitted_unrated", "lead-3": "looks_real"}
    assert outcome.document["counts"]["not_scored"] == 2 and outcome.document["counts"]["unchecked"] == 0
    check_accounting(outcome.document, [lead.observation_id for lead in leads])
    # Lead 2 is known to be exploited, so it goes on without a score.
    assert judge.asked == [["src/elsewhere.c:2", "src/reachable.c:2"]]
    assert [item["statement"] for item in judge.items] == ["message of lead-2", "message of lead-3"]
    assert records["lead-2"].goes_on and not records["lead-2"].rating.rated
    assert {name: (record.outcome, record.rating.reported, record.rating.cause) for name, record in records.items()
            if not record.goes_on} == {name: ("not_scored", level, "missing_item") for name, level in held.items()}
    policy = PackageSettings(exploration_enabled=True, exploration_reserve=5)
    assert [admission_reasons(replace(lead, first_check="not_scored"), policy) for lead in leads] == [[]] * 4
    assert admission_reasons(replace(leads[2], first_check="admitted_unrated"), PackageSettings()) != []
    assert FIRST_CHECK_RESIDUALS["not_scored"] == "first_check_not_scored"
    assert first_check_gaps(outcome.document) == (
        "lead_first_check: 3 of 4 checked leads have no decision (first_check_failed:missing_item), "
        "1 of them go to the full review",
        "lead_first_check: 2 of 4 checked leads have no valid rating after all tries and are held as not scored; "
        "they weren't vetted")


def test_a_lead_about_an_open_password_gets_its_package_without_a_score(tmp_path) -> None:
    leads = [replace(_lead("lead-0"), family="secret", rule_cwe=()), replace(_lead("lead-1"), rule_cwe=("CWE-798",)),
             _lead("lead-2")]
    outcome = _checked(leads, answer=lambda *_args: None)
    before = _states(outcome)

    moved, records = _gated(tmp_path, leads, outcome, judge := Judge())

    assert moved == Counter({"not_scored": 1}) and _states(outcome) == {**before, "lead-2": "not_scored"}
    assert {name for name, record in records.items() if record.goes_on} == {"lead-0", "lead-1"} and judge.asked == []


def test_no_score_is_needed_where_every_severity_is_vetted(tmp_path) -> None:
    vetting = VettingSettings(SEVERITY_LEVELS)
    leads = [_lead("lead-0", path="src/reachable.c")]
    outcome = _run(leads, _Model(lambda *_args: None), vetting=vetting)

    moved = gate_leads(gate(tmp_path, Judge(), vetting=vetting), leads, outcome.document, facts=_facts)

    assert not moved and _states(outcome) == {"lead-0": "unchecked"}
    assert first_check_gaps(outcome.document) == (
        "lead_first_check: 1 of 1 checked leads have no decision (first_check_failed:missing_item) and go to the full review",)


def test_the_gap_says_how_many_undecided_leads_still_go_to_the_full_review() -> None:
    """A published score can rate a lead that the model couldn't decide about."""
    leads = [_lead(f"lead-{number}") for number in range(3)]
    document = _checked(leads, answer=lambda *_args: None).document
    for row in document["leads"][1:]:
        row["state"] = "not_scored"
    document["counts"].update(unchecked=1, not_scored=2)

    assert first_check_gaps(document)[0] == (
        "lead_first_check: 3 of 3 checked leads have no decision (first_check_failed:missing_item), "
        "1 of them go to the full review")


def test_a_disagreement_about_the_severity_stops_the_job(tmp_path) -> None:
    leads = [_lead("lead-0", path="src/reachable.c")]
    outcome = _checked(leads, rate=lambda *_args: "low", admitted={"lead-0": ("reported_severity",)})
    row = outcome.document["leads"][0]
    assert row["state"] == "rated_below_vetting"
    row["score"].update(severity_floor="high", severity_ceiling="high")

    with pytest.raises(FirstCheckAccountingError):
        _gated(tmp_path, leads, outcome, Judge())


def test_an_outage_stops_the_job_and_leaves_the_leads_as_they_were(tmp_path) -> None:
    leads = [_lead("lead-0", path="src/elsewhere.c")]
    outcome = _checked(leads)
    before, gone = _states(outcome), {**GONE, "stopped": "provider_unavailable"}

    with pytest.raises(LeadCheckOutageError) as raised:
        _gated(tmp_path, leads, outcome, Judge(gone, gone, gone))

    assert is_fail_closed_exception(raised.value) and _states(outcome) == before
