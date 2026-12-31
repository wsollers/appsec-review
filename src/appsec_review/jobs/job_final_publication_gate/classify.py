"""Classify verified finding packages into publication buckets and name every limitation.

The classification only projects accepted state. A package is publishable when the accepted handoff
placed it in ``remediation_intake`` (``confirmed``) and in the verification backlog when the handoff
placed it there (``supported``, labelled unconfirmed). It is withheld, with a named reason, only
when it references an artifact class whose manifest does not exist, because that reference cannot
be verified. Claim states and ship-block statuses are never recomputed or changed.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Collection, Iterable, Mapping, Sequence

from appsec_review.interchange import ProducerGap
from appsec_review.jobs.artifacts import PRECOMPUTED_PRODUCTS, SCORES_AND_FINDINGS
from appsec_review.jobs.lost_jobs import NOT_CHECKED
from appsec_review.review.accounting import describe_incomplete
from appsec_review.review.decision_audit import contracts as audit_contracts
from appsec_review.review.decision_audit.reader import AcceptedAudit
from appsec_review.review.independent_club import AREAS_NOT_CHECKED
from appsec_review.review.models import IntegrityError
from appsec_review.review.provider_outage import NOT_CHECKED as NO_ANSWER

LIMITATION_ORDER = (
    "review_degraded", "review_empty", "review_incomplete", "lane_degraded", "jobs_lost", "gaps_recorded",
    "coverage_incomplete", "packages_not_checked", "claims_not_scored", "repeated_patterns",
    "pending_distinct_verification", "technical_severity_unrated", "decision_pending", "findings_without_scores",
    "withheld_packages", "possible_duplicates", "reference_feed_unavailable", "reference_feed_stale",
    "remediation_planning_not_run", "remediation_validation_not_run",
    "attack_chain_composition_not_run", "poc_lane_not_run", "dossiers_not_run",
    "poc_generation_gap", "attack_chains_gap", "remediation_planning_gap", "remediation_validation_gap", "dossiers_gap",
    "decision_audit_not_run", "decision_audit_unavailable", "decision_audit_partial", "decision_audit_scope",
    "compile_only_nonexecution")


# What a reader loses when one reference feed is missing or out of date.
_FEED_EFFECT = {
    "osv": "matches between dependencies and known advisories",
    "nvd": "NVD severity (CVSS) and weakness (CWE) details of dependency advisories",
    "kev": "known-exploited status of dependency advisories",
    "epss": "exploit-probability scores of dependency advisories",
    "mitre": "MITRE weakness names and descriptions",
}
# The index names a product's main feed without a prefix.
_MAIN_FEED = {"precompute.dependency_advisories": "osv", "precompute.reference_intelligence": "mitre"}
_FEED_GAP = re.compile(r"(?:(nvd|kev|epss)_)?(feed_unavailable|stale_feed): (.+)", re.DOTALL)


def reference_feed_gaps(gaps: Iterable[ProducerGap]) -> list[dict[str, str]]:
    """The reference feeds the review data index recorded as unavailable or stale, one row per feed and state."""
    rows: dict[tuple[str, str], str] = {}
    for gap in gaps:
        match = _FEED_GAP.fullmatch(gap.reason) if gap.unit_id in _MAIN_FEED else None
        if match:
            state = "unavailable" if match[2] == "feed_unavailable" else "stale"
            rows.setdefault((match[1] or _MAIN_FEED[gap.unit_id], state), match[3])
    return [{"feed": feed, "state": state, "reason": reason} for (feed, state), reason in sorted(rows.items())]


# The paid jobs that name each package the model provider gave no answer for, and what a reader calls those packages.
ASKED_PACKAGES = {"job_inference_security_review": "inference review", "job_independent_review_club": "review club",
                  "job_owasp_control_assessment": "OWASP control assessment"}
_MAX_NAMED = 20
_MAX_STATEMENT = 2000  # what the schema allows; a longer statement fails the whole gate
_UNANSWERED = re.compile(rf"(.+?: )?{re.escape(NO_ANSWER)} \((.+)\)", re.DOTALL)


def unanswered_packages(gaps: Mapping[str, Iterable[ProducerGap]]) -> dict[str, list[str]]:
    """By job, the packages with a question that the model provider never answered."""
    found: dict[str, list[str]] = {}
    for job, recorded in gaps.items():
        # An assessed control names itself in the reason, after the role that was not answered.
        names = {match[2] if match[1] or not gap.scope_id else gap.scope_id
                 for gap in recorded if (match := _UNANSWERED.fullmatch(gap.reason))}
        if names:
            found[job] = sorted(names)
    return found


_AREAS_NOT_CHECKED = re.compile(rf"{re.escape(AREAS_NOT_CHECKED)}(?P<text>(?P<count>\d+) of .+)", re.DOTALL)


def areas_not_checked(gaps: Iterable[ProducerGap]) -> dict[str, Any]:
    """What the club recorded about the areas that its limit left out: their number, and the text for the reader."""
    found = {match["text"]: int(match["count"]) for gap in gaps if (match := _AREAS_NOT_CHECKED.fullmatch(gap.reason))}
    return {"count": max(found.values()), "text": max(found, key=lambda text: (found[text], text))} if found else {}


_UNSCORED_CLAIMS = re.compile(r"(?:club_)?claim_scoring_(?:unrated|unfinished): .+", re.DOTALL)


def unscored_claim_gaps(gaps: Iterable[ProducerGap]) -> list[str]:
    """What the review recorded about claims that have no severity rating. Several steps repeat it."""
    return sorted({gap.reason for gap in gaps if _UNSCORED_CLAIMS.fullmatch(gap.reason)})


def recorded_gaps(gaps_of: Callable[[str], Iterable[ProducerGap]]) -> dict[str, Any]:
    """What ``classify`` reads from the gaps of earlier jobs. Whoever derives a gate again needs it next to the review."""
    return {"reference_feed_gaps": reference_feed_gaps(gaps_of(PRECOMPUTED_PRODUCTS.job)),
            "unscored_claim_gaps": unscored_claim_gaps(gaps_of(SCORES_AND_FINDINGS.job)),
            "unanswered_packages": unanswered_packages({job: gaps_of(job) for job in ASKED_PACKAGES}),
            "areas_not_checked": areas_not_checked(gaps_of("job_independent_review_club"))}


def decision_audit_summary(audit: AcceptedAudit | None, handoff_sha256: str) -> dict[str, Any]:
    """Only closed availability and population labels may leave the private typed sidecar."""
    if not isinstance(audit, AcceptedAudit) or audit.accepted_handoff_sha256 != handoff_sha256:
        raise IntegrityError("gate requires a typed decision audit bound to its accepted review")
    if audit.available:
        if (not isinstance(audit.manifest, audit_contracts.AuditManifest)
                or not isinstance(audit.reference, audit_contracts.ManifestRef)
                or audit.unavailable_reason is not None or not audit.settings.enabled):
            raise IntegrityError("gate received an incoherent available decision audit")
        audit.reference.verify(audit.manifest, expected_origin=audit.manifest.origin)
        incomplete = {row.population.value for row in audit.manifest.coverage
                      if row.expected is None or row.omitted or row.unavailable != 0}
        if audit.lead_membership_unavailable:
            incomplete.add(audit_contracts.Population.PROPOSALS.value)
    else:
        if (audit.reference is not None or audit.records or audit.continuations
                or audit.unavailable_reason not in {"disabled", "legacy_unrecorded", "capacity_exceeded",
                                                    "input_unavailable"}
                or (audit.unavailable_reason == "disabled" and audit.settings.enabled)
                or (audit.unavailable_reason in {"capacity_exceeded", "input_unavailable"}
                    and not audit.settings.enabled)):
            raise IntegrityError("gate received an incoherent unavailable decision audit")
        incomplete = set()
    return {"available": audit.available, "unavailable_reason": audit.unavailable_reason,
            "incomplete_populations": sorted(incomplete)}


def withheld_reasons(package: Mapping[str, Any], *, poc_outcomes: Collection[tuple[Any, Any, Any]],
                     chain_ids: Collection[str]) -> list[str]:
    reasons = []
    poc = package["poc"]
    if poc is not None and (package["finding_package_id"], poc["status"], poc["result_id"]) not in poc_outcomes:
        reasons.append("poc_outcome_unavailable")
    if not all(chain_id in chain_ids for chain_id in package["attack_chains"]):
        reasons.append("attack_chain_unavailable")
    return reasons


def bucket_packages(packages: Sequence[Mapping[str, Any]], partition: Mapping[str, Sequence[str]],
                    attachments: Mapping[str, Any]
                    ) -> list[dict[str, Any]]:
    """Place every package in exactly one bucket; a package the handoff did not partition is an error."""
    confirmed, supported = set(partition["confirmed"]), set(partition["supported"])
    poc_outcomes = {(row["finding_package_id"], row["status"], row["result_id"])
                    for row in attachments.get("poc_generation", ())}
    chain_ids = {row["chain_id"] for row in attachments.get("attack_chains", ())}
    placed = []
    for package in sorted(packages, key=lambda item: item["finding_package_id"]):
        identity = package["finding_package_id"]
        reasons = withheld_reasons(package, poc_outcomes=poc_outcomes, chain_ids=chain_ids)
        if reasons:
            bucket = "withheld"
        elif identity in confirmed and package["state"] == "confirmed":
            bucket = "publishable"
        elif identity in supported and package["state"] == "supported":
            bucket = "verification_backlog"
        else:
            raise IntegrityError(f"finding package is not in the handoff partition for its state: {identity}")
        placed.append({**package, "bucket": bucket, "withheld_reasons": reasons})
    return placed


def package_counts(packages: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    counts = {bucket: sum(1 for item in packages if item["bucket"] == bucket)
              for bucket in ("publishable", "verification_backlog", "withheld")}
    if sum(counts.values()) != len(packages):
        raise IntegrityError("a finding package is in no bucket or in more than one")
    return {"total": len(packages), **counts, "exact": True}


def _limitation(identity: str, kind: str, statement: str, count: int = 0) -> dict[str, Any]:
    return {"limitation_id": identity, "kind": kind, "statement": statement[:_MAX_STATEMENT], "count": count}


def lost_jobs_statement(jobs: Sequence[str]) -> str:
    """Name every lost job. If the reasons do not all fit, the names come first and the last reasons are left out."""
    lead = f"{len(jobs)} optional job(s) failed twice and the review went on without their results: "
    unknown = "What they would have found is unknown, not absent."
    statement = lead + "; ".join(f"{NOT_CHECKED[job]} ({job})" for job in jobs) + f". {unknown}"
    shown = len(jobs)
    while len(statement) > _MAX_STATEMENT and shown:
        shown -= 1
        reasons = "; ".join([*(NOT_CHECKED[job] for job in jobs[:shown]), f"and {len(jobs) - shown} more"])
        statement = f"{lead}{', '.join(jobs)}. {unknown} In the same order: {reasons}."
    return statement


def repeated_pattern_limitations(patterns: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The limitation for sites reviewed only through representatives, if there are any."""
    if not patterns:
        return []
    further = sum(group["further_sites"] for group in patterns)
    found_real = [group for group in patterns if group["same_pattern_claim_ids"]]
    statement = (f"{further} further sites of the same pattern, not individually reviewed: {len(patterns)} repeated "
                 "scanner pattern(s) were reviewed through a few representative sites each. The SAST alert "
                 "accounting lists every site.")
    if found_real:
        detail = "; ".join(f"{group['further_sites']} sites of {group['rule_id']} ({group['group_id']}) with "
                           + ", ".join(group["same_pattern_claim_ids"][:3]) for group in found_real[:5])
        statement += (f" {sum(group['further_sites'] for group in found_real)} of them repeat the pattern of a "
                      f"supported or confirmed claim and need review with it: {detail}.")
    return [_limitation("repeated_patterns", "gap", statement, further)]


def package_limitations(packages: Sequence[Mapping[str, Any]], warning: str | None) -> list[dict[str, Any]]:
    """The limitations that follow from ``packages`` alone."""
    found: list[dict[str, Any]] = []

    def add(identity: str, kind: str, statement: str, count: int) -> None:
        found.append(_limitation(identity, kind, statement, count))

    pending = [item for item in packages if item["ship_block"]["status"] == "ship_blocking_pending_distinct_verification"]
    if pending:
        add("pending_distinct_verification", "gap", f"{len(pending)} finding package(s) would block shipment but were "
            "verified on a red cell's model, so they are published as ship_blocking_pending_distinct_verification."
            + (f" {warning}" if warning else ""), len(pending))
    unrated = [item for item in packages if "technical_severity_unrated" in item["ship_block"]["reasons"]]
    if unrated:
        add("technical_severity_unrated", "gap", f"{len(unrated)} finding package(s) have no application_risk_matrix/3 "
            "technical severity. Unrated is a gap to resolve, not a low-risk verdict.", len(unrated))
    undecided = [item for item in packages if item["ship_block"]["status"] == "decision_pending"]
    if undecided:
        add("decision_pending", "gap", f"{len(undecided)} finding package(s) have a ship-block decision pending: "
            "their technical severity is not yet rated because scoring factors are missing. This is not a release "
            "decision and not a verdict that the finding is safe to ship.", len(undecided))
    unscored = [item for item in packages if not item["scores"]]
    if unscored:
        add("findings_without_scores", "gap", f"{len(unscored)} finding package(s) have no score package.", len(unscored))
    withheld = [item for item in packages if item["bucket"] == "withheld"]
    if withheld:
        add("withheld_packages", "gap", f"{len(withheld)} finding package(s) are withheld because they reference proof or "
            "attack-chain artifacts whose manifests do not exist; they are listed with their ship-block status.",
            len(withheld))
    return found


def limitations(verified: Mapping[str, Any], packages: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Every named limitation, in a fixed order; ``gap`` ones make the publication non-clean."""
    review, accounting = verified["review"], verified["accounting"]
    found: dict[str, dict[str, Any]] = {}

    def add(identity: str, kind: str, statement: str, count: int = 0) -> None:
        found[identity] = _limitation(identity, kind, statement, count)

    gaps = len(verified["gap_ids"])
    by_class = {key: value for key, value in sorted(accounting["gaps_by_class"].items()) if value}
    classes = ", ".join(f"{key} {value}" for key, value in by_class.items()) or "none by class"
    if review["status"] == "DEGRADED":
        add("review_degraded", "gap", "The inference review finished DEGRADED: at least one gap or failed lane is "
            "accounted. A degraded review is never a clean verdict.", gaps)
    if review["status"] == "EMPTY":
        add("review_empty", "gap", "The inference review produced no claims. An empty result is not evidence that the "
            "target is free of defects.", 0)
    if review["review_incomplete"]:
        detail = describe_incomplete({**accounting, "lanes": verified["lanes"]})
        add("review_incomplete", "gap", f"The review is incomplete: {detail}. No consumer may present this review as "
            "complete.", gaps)
    degraded = [lane for lane in verified["lanes"] if lane["outcome"] in {"DEGRADED", "FAILED", "CANCELED"}]
    if degraded:
        detail = "; ".join(f"{lane['lane']} {lane['outcome']} ({lane['gapped_cells']} gapped cells, "
                           f"{lane['gapped_packages']} gapped packages, {lane['cells_missing']} missing cells)"
                           for lane in degraded)
        add("lane_degraded", "gap", f"A review lane did not complete: {detail}.", sum(l["gapped_cells"] for l in degraded))
    lost = verified.get("jobs_lost", ())
    if lost:
        add("jobs_lost", "gap", lost_jobs_statement([row["job"] for row in lost]), len(lost))
    if gaps:
        add("gaps_recorded", "gap", f"{gaps} gaps are recorded in the claim ledger ({classes}). Each is an unresolved "
            "limit of this review and not evidence that a target is clean.", gaps)
    summary = verified["coverage"]["summary"]
    uncovered = sum(count for status, count in summary.items() if status != "reviewed")
    if uncovered:
        add("coverage_incomplete", "gap", f"{uncovered} of {verified['coverage']['rows']} lane B coverage cells are not "
            "reviewed (" + ", ".join(f"{key} {value}" for key, value in sorted(summary.items())) + "). "
            + verified["coverage"]["statement"] + ".", uncovered)
    unanswered, areas = verified.get("unanswered_packages"), verified.get("areas_not_checked")
    not_checked, areas_count = "", 0
    if areas:
        areas_count = areas["count"]
        not_checked = f"Review club: {areas['text']}. What is wrong there is unknown, not absent."
    if unanswered:
        count = sum(map(len, unanswered.values()))
        # All counts come before the first name: a long statement is cut at its end.
        counts = ", ".join(f"{ASKED_PACKAGES[job]} {len(names)}" for job, names in unanswered.items())
        detail = "; ".join(
            f"{ASKED_PACKAGES[job]}: {', '.join(names[:_MAX_NAMED])}"
            + (f" and {len(names) - _MAX_NAMED} more" if len(names) > _MAX_NAMED else "")
            for job, names in unanswered.items())
        # The areas go first: their text is bounded, so the counts of both stay in the statement.
        add("packages_not_checked", "gap", f"{not_checked} {count} package(s) were not fully checked because the model provider gave no "
            f"answer, also when asked again ({counts}). What is wrong there is unknown, not absent. {detail}.".lstrip(), count + areas_count)
    elif areas:
        add("packages_not_checked", "gap", not_checked, areas_count)
    if unscored := verified.get("unscored_claim_gaps", ()):
        add("claims_not_scored", "gap", "Some claims have no severity rating. They were held and not vetted, except those that "
            "are known to be exploited or about an open password or key. That is not evidence that the target is free of "
            "defects. " + "; ".join(unscored) + ".", len(unscored))
    for item in (*repeated_pattern_limitations(verified.get("repeated_patterns", ())),
                 *package_limitations(packages, verified["verification"]["warning"])):
        found[item["limitation_id"]] = item
    if verified["possible_duplicate_pairs"]:
        add("possible_duplicates", "gap", f"{verified['possible_duplicate_pairs']} claim pair(s) are nominated as possible "
            "duplicates and were not merged.", verified["possible_duplicate_pairs"])
    for state, consequence in (("unavailable", "is missing from this review; its absence is not evidence of low risk"),
                               ("stale", "may be out of date")):
        feeds = [row for row in verified.get("reference_feed_gaps", ()) if row["state"] == state]
        if feeds:
            detail = "; ".join(f"{row['feed'].upper()} feed ({_FEED_EFFECT[row['feed']]}): {row['reason']}" for row in feeds)
            add(f"reference_feed_{state}", "gap", f"Reference data {consequence}. {detail}.", len(feeds))
    not_run = {"poc_generation": "poc_lane_not_run", "attack_chains": "attack_chain_composition_not_run",
               "remediation_planning": "remediation_planning_not_run",
               "remediation_validation": "remediation_validation_not_run", "dossiers": "dossiers_not_run"}
    for name, record in verified["capabilities"].items():
        if record["disposition"] == "SKIPPED_POLICY":
            add(not_run[name], "not_run", f"{name}: {record['reason']}")
        elif record["disposition"] == "GAP":
            add(f"{name}_gap", "gap", f"{name}: {record['reason']}",
                max(1, record["gap_count"] + record["omitted_count"]))
    audit = verified.get("_decision_audit", {"available": False, "unavailable_reason": "legacy_unrecorded",
                                           "incomplete_populations": []})
    if not audit["available"]:
        reason = audit["unavailable_reason"]
        if reason in {"disabled", "legacy_unrecorded"}:
            statement = ("Disabled by the run's frozen policy." if reason == "disabled" else
                         "The historical accepted review did not produce decision audit records.")
            add("decision_audit_not_run", "not_run", f"Decision audit: {statement} Audit coverage is unavailable.")
        else:
            add("decision_audit_unavailable", "gap",
                f"Decision audit is unavailable ({reason}); no complete decision trace is certified.", 1)
    else:
        populations = audit["incomplete_populations"]
        if populations:
            add("decision_audit_partial", "gap",
                "Decision audit has omitted, unavailable or unknown coverage in population classes: "
                + ", ".join(populations) + ". The count is affected population classes, not mixed record units.",
                len(populations))
        add("decision_audit_scope", "notice", "Decision audit availability describes model-free decision traceability, "
            "not complete investigation, independent verification or target safety.")
    add("compile_only_nonexecution", "notice", "PoC functions, negative controls and remediation regressions were "
        "not executed by policy. Compile checks are not runtime reproduction; build checks do not resolve findings.")
    return [found[identity] for identity in LIMITATION_ORDER if identity in found]


def classify(verified: Mapping[str, Any]) -> dict[str, Any]:
    packages = bucket_packages(verified["packages"], verified["partition"], verified["attachments"])
    found = limitations(verified, packages)
    return {
        "packages": packages, "package_counts": package_counts(packages),
        "buckets": {bucket: [item["finding_package_id"] for item in packages if item["bucket"] == bucket]
                    for bucket in ("publishable", "verification_backlog", "withheld")},
        "limitations": found,
        "status": "PUBLISHABLE_WITH_LIMITATIONS" if any(item["kind"] == "gap" for item in found) else "PUBLISHABLE",
    }


def gate_document(schema: str, verified: Mapping[str, Any], classification: Mapping[str, Any]) -> dict[str, Any]:
    """Assemble the gate document (schema ``final-publication-gate/2``)."""
    return {
        "schema": schema, "run_id": verified["run_id"], "review": verified["review"], "inputs": verified["inputs"],
        "capabilities": verified["capabilities"], "attachments": verified["attachments"],
        "accounting": verified["accounting"], "ship_block": verified["ship_block"],
        "verification": verified["verification"], "coverage": verified["coverage"],
        "packages": classification["packages"], "package_counts": classification["package_counts"],
        "buckets": classification["buckets"], "limitations": classification["limitations"],
        "gap_ids": verified["gap_ids"], "status": classification["status"], "bindings": verified["bindings"],
    }
