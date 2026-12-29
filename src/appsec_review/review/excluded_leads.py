"""The leads a review does not reason over in lane A, in one readable artifact.

``lead-packages.json`` carries the package manifest's admission list (every observation with its status), but a
reader who asks "what did the review leave out, and why" should not have to sift 1,268 entries for the 1,246 that
were not admitted. ``excluded_leads_document`` lists exactly those: leads outside the review scope (vendored,
sdk, generated, test or stylistic), leads neither of whose severities qualifies under ``lanes.lead_admission``
and ``lanes.lead_admission_basis``, leads reported unknown without an assessed severity, exploration-reserve
cutoffs, and leads that the first check looked at and did not take further, each with its scanner, rule, location,
both severities (reported and assessed, with the assessment's source) and the admission basis, the reason, and
whether lane B still sees it on a hunt menu, so a reader can tell "reported medium, assessed high, admitted" from
"reported medium, assessed medium, excluded". Messages are left out: a
secret-family lead's message may carry the literal (``secret-redaction/1``); the rule and location identify it.

``first_check`` is what the cheap model said of the lead (``review.lead_first_check``): its reason, and in
``would_admit`` the reasons that would have admitted the lead without that check. It was a look, not a review, and does
not say that the place is safe. The reason is left out for the secret family, as the message is.

``repeated_patterns`` lists the groups whose representatives lane A reviews for them (``repeated-pattern/1``); each
further site is a row with ``residual_coverage`` ``repeated_pattern`` and its group id, and was not reviewed itself.
When the first check set all representatives aside, a further site has their residual, names one of them in
``canonical_lead_id``, and has no ``first_check`` of its own.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Mapping

from appsec_review.review.lead_families import Lead, LeadCollection
from appsec_review.review.packages import Assembly
from appsec_review.review.repeated_patterns import RESIDUAL, reviewed_patterns

SCHEMA = "appsec-review/inference-review-excluded-leads/1"


def _first_check(lead: Lead, answer: Mapping[str, Any]) -> dict[str, Any] | None:
    if lead.first_check is None:
        return None
    return {"state": lead.first_check, "answered_by": answer.get("answered_by"),
            "reason": None if lead.family == "secret" else answer.get("reason"),
            "would_admit": list(answer.get("would_admit", ()))}


def _lead_row(lead: Lead, entry: Mapping[str, Any], hunted: bool, basis: str,
              answer: Mapping[str, Any]) -> dict[str, Any]:
    assessed = lead.assessed_severity
    row: dict[str, Any] = {
        "lead_id": lead.observation_id, "lead_family": lead.family, "scanner": lead.scanner, "rule_id": lead.rule_id,
        "path": lead.path, "start_line": lead.start_line, "location_exact": lead.location_exact,
        "reported_severity": lead.reported_severity, "effective_severity": lead.effective_severity,
        "severity_from": lead.effective_from,
        "assessed_severity": assessed.value if assessed is not None else None,
        "assessed_source": assessed.source if assessed is not None else None,
        "admission_basis": basis, "rule_cwe": list(lead.rule_cwe),
        "residual_coverage": entry["residual_coverage"], "reasons": list(entry.get("reasons", ())),
        "exclusion": entry.get("exclusion"), "exclusion_detail": entry.get("exclusion_detail"),
        "first_check": _first_check(lead, answer), "hunted": hunted,
    }
    if entry.get("canonical_lead_id") is not None:
        row["canonical_lead_id"] = entry["canonical_lead_id"]
    return row


def excluded_leads_document(collection: LeadCollection, assembly: Assembly, *, run_id: str, manifest_sha256: str,
                            policy: Mapping[str, Any], triage: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Every lead the package manifest did not admit to lane A, with the reason and lane B coverage.

    ``triage`` is the ``lead-triage.json`` document, whose first check says why it set a lead aside.
    """
    answers = {row["lead_id"]: row for row in ((triage or {}).get("first_check") or {}).get("leads", ())}
    by_id: dict[str, Lead] = {lead.observation_id: lead for lead in collection.leads}
    by_id.update({item.lead.observation_id: item.lead for item in collection.excluded})
    hunted = {lead_id for package in assembly.packages if package.kind == "hunt" for lead_id in package.lead_ids}
    groups = reviewed_patterns(collection.repeated_patterns, {
        entry["lead_id"] for entry in assembly.manifest["admission"] if entry["status"] == "admitted"})
    group_of = {member: pattern.group_id for pattern, _ in groups for member in pattern.members}
    basis = str(policy.get("lead_admission_basis") or assembly.manifest["settings"].get("admission_basis") or "either")
    rows = []
    for entry in assembly.manifest["admission"]:
        if entry["status"] == "admitted":
            continue
        lead = by_id.get(entry["lead_id"])
        if lead is None:          # the manifest and the collection come from one assembly; this never happens
            raise ValueError(f"admission entry names a lead the collection does not hold: {entry['lead_id']}")
        row = _lead_row(lead, entry, entry["lead_id"] in hunted, basis, answers.get(entry["lead_id"], {}))
        if entry["residual_coverage"] == RESIDUAL:
            row["repeated_pattern"] = group_of[entry["lead_id"]]
        rows.append(row)
    rows.sort(key=lambda row: (row["residual_coverage"], row["exclusion"] or "", row["path"] or "",
                               row["start_line"] or 0, row["lead_id"]))
    counts = Counter(row["residual_coverage"] for row in rows)
    exclusions = Counter(row["exclusion"] for row in rows if row["exclusion"])
    return {
        "schema": SCHEMA, "run_id": run_id, "manifest_sha256": manifest_sha256,
        "policy": dict(policy),
        "counts": {"observations": len(assembly.manifest["admission"]),
                   "admitted": sum(1 for entry in assembly.manifest["admission"] if entry["status"] == "admitted"),
                   "excluded": len(rows), "by_residual_coverage": dict(sorted(counts.items())),
                   "by_exclusion": dict(sorted(exclusions.items())),
                   "hunted": sum(1 for row in rows if row["hunted"])},
        "repeated_patterns": [{**pattern.record(), "admitted_representatives": list(representatives)}
                              for pattern, representatives in groups],
        "leads": rows,
    }
