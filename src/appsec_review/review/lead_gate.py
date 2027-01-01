"""The gate for scanner leads: the first check rated them, now the reachability step sees those that would get a package.

A lead that would get one but has no valid rating is held as ``not_scored`` and gets none, unless it is known to be
exploited or about an open password or key. A lead that the first check left out for another reason than its severity
keeps that reason and gets no gate record.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from typing import Any

from appsec_review.config.vetting import VettingSettings

from .issue_gate import IssueGate, ScoredIssue
from .issue_scores import SCORED
from .issue_stream import LEAD_SCOPE, Outcome, Rating, lacks_score
from .lead_families import (
    FIRST_CHECK_FILE_NOT_BUILT, FIRST_CHECK_FILE_NOT_PARSED, FIRST_CHECK_MISSING_FACT, FIRST_CHECK_NO_INPUT_PATH,
    FIRST_CHECK_NO_ROUTE_FOUND, FIRST_CHECK_NOT_REACHABLE, FIRST_CHECK_NOT_SCORED, FIRST_CHECK_RATED_BELOW,
    FIRST_CHECK_RESIDUALS, Lead,
)
from .lead_first_check import FirstCheckAccountingError, check_accounting

#: The first-check state of a lead that the gate sets aside.
STATES = {Outcome.BELOW_SEVERITY: FIRST_CHECK_RATED_BELOW, Outcome.NOT_SCORED: FIRST_CHECK_NOT_SCORED,
          Outcome.NOT_REACHABLE: FIRST_CHECK_NOT_REACHABLE,
          Outcome.NO_INPUT_PATH: FIRST_CHECK_NO_INPUT_PATH, Outcome.NO_ROUTE_FOUND: FIRST_CHECK_NO_ROUTE_FOUND,
          Outcome.MISSING_FACT: FIRST_CHECK_MISSING_FACT, Outcome.FILE_NOT_BUILT: FIRST_CHECK_FILE_NOT_BUILT,
          Outcome.FILE_NOT_PARSED: FIRST_CHECK_FILE_NOT_PARSED}


def gate_leads(gate: IssueGate, leads: Iterable[Lead], document: dict[str, Any], *,
               facts: Callable[[Lead], Mapping[str, Any]]) -> Counter[str]:
    """Record what the gate says of the checked leads and change the state of those that it holds or that the
    reachability step sets aside.

    ``document`` is the first check's record, changed in place. Returns how many leads changed their state, by the new
    one. Such a row keeps its earlier state as ``first_check_state``.
    """
    by_id = {lead.observation_id: lead for lead in leads}
    rows = {row["lead_id"]: row for row in document["leads"]
            if row["state"] == FIRST_CHECK_RATED_BELOW or row["state"] not in FIRST_CHECK_RESIDUALS}
    records = gate.settle("lead", "", [_issue(by_id[lead_id], row, gate.vetting, facts) for lead_id, row in rows.items()],
                          scope=LEAD_SCOPE)
    moved: Counter[str] = Counter()
    for lead_id, row in rows.items():
        state = STATES.get(records[lead_id].outcome)
        if (state == FIRST_CHECK_RATED_BELOW) != (row["state"] == FIRST_CHECK_RATED_BELOW):
            raise FirstCheckAccountingError(f"lead {lead_id} is {row['state']}, but the gate says {records[lead_id].outcome}")
        if state is None or state == row["state"]:
            continue
        document["counts"][row["state"]] -= 1
        document["counts"][state] += 1
        row["first_check_state"], row["state"] = row["state"], state
        moved[state] += 1
    check_accounting(document, by_id)
    return moved


def _issue(lead: Lead, row: Mapping[str, Any], vetting: VettingSettings,
           facts: Callable[[Lead], Mapping[str, Any]]) -> ScoredIssue:
    issue = ScoredIssue(
        issue_id=lead.observation_id, tools=(lead.scanner,), weaknesses=tuple(lead.rule_cwe),
        statement=lead.message or lead.rule_id or "", rating=lead_rating(row, reported=lead.reported_severity),
        locations=({"path": lead.path, "start_line": lead.start_line},) if lead.path else (),
        facts={"family": lead.family}, known_exploited=lead.kev_listed is True)
    if row["state"] == FIRST_CHECK_RATED_BELOW or lacks_score(issue.rating, vetting):
        return issue            # severity already decides, so nothing is asked about it
    return replace(issue, facts=facts(lead))


def lead_rating(row: Mapping[str, Any], *, reported: str | None = None) -> Rating:
    """The rating in a row of the first check. Its state says whether a rated lead goes on, whatever the reason.

    A lead that stayed undecided after the third look goes on without one when its row says so.
    """
    score = row.get("score")
    if score is None:
        return Rating(reported=reported)
    scored, below = score["status"] == SCORED, row["state"] == FIRST_CHECK_RATED_BELOW
    return Rating(
        floor=score["severity_floor"] if scored else None, ceiling=score["severity_ceiling"] if scored else None,
        model=score["model"] or "", reason=score["reason"], lines=tuple(score["lines"]), basis=score["basis"],
        cause=score["cause"], critical_type=next(iter(row.get("critical_types", ())), None) if scored and below else None,
        goes_on=scored and not below or row.get("undecided_review") is True, reported=reported)


__all__ = ["STATES", "gate_leads", "lead_rating"]
