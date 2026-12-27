"""The gate for scanner leads: what the first check keeps must also be reachable to get a package."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace

import pytest

from appsec_review.config import VettingSettings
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


def test_a_lead_without_a_valid_score_goes_on_when_nothing_rules_it_out(tmp_path) -> None:
    leads = [_lead("lead-0", path="src/reachable.c"), _lead("lead-1", path="src/not_reachable.c")]
    outcome = _checked(leads, answer=lambda *_args: None)
    assert set(_states(outcome).values()) == {"unchecked"}

    _, records = _gated(tmp_path, leads, outcome, Judge())

    assert _states(outcome) == {"lead-0": "unchecked", "lead-1": "not_reachable"}
    assert records["lead-0"].goes_on and not records["lead-0"].rating.rated
    assert first_check_gaps(outcome.document)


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
