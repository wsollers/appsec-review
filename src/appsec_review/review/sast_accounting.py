"""Complete, non-truncated SAST alert accounting and deterministic pagination.

Every in-scope SAST observation is frozen into ``eligible_alerts`` (disjoint from
``excluded_out_of_scope``) and mapped to exactly one :class:`SastAlertRecord` carrying a closed
disposition from ``appsec_review.review.team_contracts``.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from appsec_review.review.issue_stream import PROGRESS, IssueRecord, Outcome
from appsec_review.review.lead_families import FIRST_CHECK_RESIDUALS, LeadCollection
from appsec_review.review.repeated_patterns import RESIDUAL as REPEATED_PATTERN_RESIDUAL
from appsec_review.review.team_contracts import (
    SAST_ALERT_ACCOUNTING_SCHEMA,
    SAST_SET_ASIDE_PREFIX,
    ExcludedObservationRecord,
    SastAlertRecord,
    SastIncompleteReason,
    SastTerminalDisposition,
    sast_incomplete_disposition,
)

__all__ = [
    "DISMISSING_CLAIM_STATES",
    "RESOLVED_CLAIM_STATES",
    "UNRESOLVED_CLAIM_STATES",
    "build_sast_alert_accounting",
    "iter_eligible_alert_pages",
]

RESOLVED_CLAIM_STATES: frozenset[str] = frozenset({
    "confirmed",
    "supported",
    "contradicted",
    "not_reachable",
    "not_exploitable_in_observed_configuration",
    "out_of_scope",
})
DISMISSING_CLAIM_STATES: frozenset[str] = frozenset({
    "contradicted",
    "not_reachable",
    "not_exploitable_in_observed_configuration",
    "out_of_scope",
})
UNRESOLVED_CLAIM_STATES: frozenset[str] = frozenset({
    "proposed",
    "insufficient_evidence",
    "coverage_gap",
})


def _alert_id(item: Any) -> str:
    if isinstance(item, Mapping):
        raw = item.get("observation_id") or item.get("lead_id")
    else:
        raw = getattr(item, "observation_id", None) or getattr(item, "lead_id", None)
    if not isinstance(raw, str) or not raw:
        raise ValueError(f"alert item lacks a non-empty observation_id/lead_id: {item!r}")
    return raw


def iter_eligible_alert_pages(
    alerts: Sequence[Any],
    *,
    page_size: int = 256,
    after_id: str | None = None,
) -> Iterator[tuple[tuple[Any, ...], str | None]]:
    """Deterministically paginate alerts sorted by ``observation_id`` without drops or duplicates."""
    if isinstance(page_size, bool) or not isinstance(page_size, int) or page_size < 1:
        raise ValueError(f"page_size must be a positive integer, got {page_size!r}")
    if after_id is not None and not isinstance(after_id, str):
        raise ValueError("after_id must be a string or None")

    keyed: list[tuple[str, Any]] = []
    seen: set[str] = set()
    for item in alerts:
        aid = _alert_id(item)
        if aid in seen:
            raise ValueError(f"duplicate alert observation_id in pagination input: {aid!r}")
        seen.add(aid)
        keyed.append((aid, item))
    keyed.sort(key=lambda pair: pair[0])

    if after_id is not None:
        keyed = [pair for pair in keyed if pair[0] > after_id]

    total = len(keyed)
    for offset in range(0, total, page_size):
        window = keyed[offset : offset + page_size]
        next_cursor = window[-1][0] if offset + len(window) < total else None
        yield tuple(item for _, item in window), next_cursor


def _canonical_claim(claim_id: str, claims: Mapping[str, Mapping[str, Any]]) -> str | None:
    seen: set[str] = set()
    current = claim_id
    while current in claims and claims[current].get("state") == "duplicate":
        if current in seen:
            return None
        seen.add(current)
        target = claims[current].get("duplicate_of")
        if not isinstance(target, str) or not target:
            return None
        current = target
    return current if current in claims else None


def _normalize_projection(
    projection_doc: Mapping[str, Any] | None,
) -> tuple[dict[str, dict[str, Any]], dict[str, set[str]]] | None:
    if projection_doc is None:
        return None
    raw_claims = projection_doc.get("claims", ())
    claims: dict[str, dict[str, Any]] = {}
    if isinstance(raw_claims, Mapping):
        for cid, record in raw_claims.items():
            if isinstance(record, Mapping):
                claims[str(cid)] = dict(record)
    else:
        for record in raw_claims:
            if isinstance(record, Mapping) and isinstance(record.get("claim_id"), str):
                claims[record["claim_id"]] = dict(record)

    cell_packages: dict[str, set[str]] = {}
    if isinstance(projection_doc.get("cell_packages"), Mapping):
        for cell_id, pkgs in projection_doc["cell_packages"].items():
            cell_packages[str(cell_id)] = {str(pkg) for pkg in pkgs if isinstance(pkg, str) and pkg}
    elif isinstance(projection_doc.get("cells"), Mapping):
        for cell_id, records in projection_doc["cells"].items():
            if isinstance(records, Iterable) and not isinstance(records, (str, bytes, Mapping)):
                cell_packages[str(cell_id)] = {
                    str(rec["package_id"])
                    for rec in records
                    if isinstance(rec, Mapping) and isinstance(rec.get("package_id"), str) and rec["package_id"]
                }
    return claims, cell_packages


def _claims_by_package(
    lane_doc: Mapping[str, Any] | None,
    claims: Mapping[str, Mapping[str, Any]],
    cell_packages: Mapping[str, set[str]],
) -> dict[str, set[str]]:
    by_pkg: dict[str, set[str]] = {}
    if lane_doc is not None and isinstance(lane_doc.get("proposals"), Mapping):
        for claim_id, owners in lane_doc["proposals"].items():
            if isinstance(owners, Iterable) and not isinstance(owners, (str, bytes, Mapping)):
                for pkg_id in owners:
                    if isinstance(pkg_id, str) and pkg_id:
                        by_pkg.setdefault(pkg_id, set()).add(str(claim_id))
    for claim_id, claim in claims.items():
        pkgs: set[str] = set()
        for cell_id in claim.get("origin_cell_ids") or ():
            pkgs.update(cell_packages.get(str(cell_id), ()))
        if claim.get("lane") == "lead" and isinstance(claim.get("package_id"), str) and claim["package_id"]:
            pkgs.add(claim["package_id"])
        for pkg_id in claim.get("origin_packages") or ():
            if isinstance(pkg_id, str) and pkg_id.startswith("finding_lead-"):
                pkgs.add(pkg_id)
        for pkg_id in pkgs:
            by_pkg.setdefault(pkg_id, set()).add(claim_id)
    return by_pkg


def _unadmitted_disposition(entry: Mapping[str, Any]) -> tuple[str, str]:
    residual = str(entry.get("residual_coverage") or "")
    reasons = {str(item) for item in (entry.get("reasons") or ())}
    if residual in FIRST_CHECK_RESIDUALS.values():
        return sast_incomplete_disposition(residual), residual
    if residual in {"exploration_reserve_cutoff", "exploration_cutoff"} or bool(
        reasons & {"exploration_cutoff", "exploration_reserve_cutoff"}
    ):
        return (
            sast_incomplete_disposition(SastIncompleteReason.EXPLORATION_CUTOFF),
            residual or "exploration_reserve_cutoff",
        )
    if residual == REPEATED_PATTERN_RESIDUAL:
        return sast_incomplete_disposition(SastIncompleteReason.REPEATED_PATTERN), residual
    if residual == "unassessed_unknown" or "unassessed_unknown" in reasons:
        return (
            sast_incomplete_disposition(SastIncompleteReason.UNASSESSED_UNKNOWN),
            "unassessed_unknown",
        )
    if residual in {"budget_deferred", "package_budget_cutoff", "budget_cutoff"} or bool(
        reasons & {"budget_deferred", "package_budget_cutoff", "budget_cutoff"}
    ):
        return (
            sast_incomplete_disposition(SastIncompleteReason.BUDGET_DEFERRED),
            residual or "budget_deferred",
        )
    return (
        sast_incomplete_disposition(SastIncompleteReason.SEVERITY_POLICY),
        residual or "outside_admission_policy",
    )


@dataclass(slots=True)
class _SetAside:
    """What the issue gate set aside of one lead or one lead package."""

    outcome: Outcome = Outcome.BELOW_SEVERITY
    rationale: str = ""
    claim_ids: set[str] = field(default_factory=set)

    def add(self, record: IssueRecord) -> None:
        if not self.rationale or PROGRESS[record.outcome] > PROGRESS[self.outcome]:
            self.outcome, self.rationale = record.outcome, f"{record.label}: severity {record.rating.text}"
        if not record.is_lead:
            self.claim_ids.add(record.issue_id)

    @property
    def disposition(self) -> str:
        return f"{SAST_SET_ASIDE_PREFIX}{self.outcome.value}"


def _set_aside(gate: Iterable[IssueRecord], claims: Mapping[str, Any],
               ) -> tuple[dict[str, _SetAside], dict[str, _SetAside], dict[str, set[str]]]:
    """What was set aside by lead and by lead package; a lead with an issue that goes on isn't set aside.

    Two packages can propose the same claim. If one set it aside and the other vetted it, the last dictionary links
    the first package to it.
    """
    by_lead, by_package, going_on = dict[str, _SetAside](), dict[str, _SetAside](), set[str]()
    vetted_elsewhere: dict[str, set[str]] = {}
    for record in gate:
        leads = (record.issue_id,) if record.is_lead else record.leads
        packages = {item["package_id"] for item in record.proposals
                    if item["lane"] == "lead" and item["outcome"] != Outcome.PASSED} - {""}
        if record.outcome is Outcome.PASSED or record.issue_id in claims:
            going_on.update(leads)
            for package in packages:
                vetted_elsewhere.setdefault(package, set()).add(record.issue_id)
            continue
        for lead in leads:
            by_lead.setdefault(lead, _SetAside()).add(record)
        for package in packages:
            by_package.setdefault(package, _SetAside()).add(record)
    return {lead: item for lead, item in by_lead.items() if lead not in going_on}, by_package, vetted_elsewhere


def _repeated_patterns(excluded_leads_doc: Mapping[str, Any] | None,
                       records: Iterable[SastAlertRecord]) -> list[dict[str, Any]]:
    """The repeated-pattern groups with what the review concluded about each representative.

    A supported or confirmed claim on a representative makes the group's further sites same-pattern sites of that
    finding. They stay ``incomplete:repeated_pattern``: nothing reviewed them individually.
    """
    by_id = {record.observation_id: record for record in records}
    groups = []
    for group in (excluded_leads_doc or {}).get("repeated_patterns") or ():
        reviewed = [by_id[lead_id] for lead_id in group["admitted_representatives"] if lead_id in by_id]
        groups.append({
            **group,
            "representative_outcomes": [
                {"observation_id": record.observation_id, "disposition": record.disposition,
                 "claim_ids": list(record.claim_ids), "final_claim_states": list(record.final_claim_states)}
                for record in reviewed],
            "same_pattern_claim_ids": sorted({
                claim_id for record in reviewed if {"supported", "confirmed"} & set(record.final_claim_states)
                for claim_id in record.claim_ids}),
        })
    return groups


def build_sast_alert_accounting(
    *,
    manifest: Mapping[str, Any],
    collection: LeadCollection | None = None,
    lead_packages_doc: Mapping[str, Any] | None = None,
    lane_doc: Mapping[str, Any] | None = None,
    projection_doc: Mapping[str, Any] | None = None,
    excluded_leads_doc: Mapping[str, Any] | None = None,
    gate: Iterable[IssueRecord] = (),
) -> dict[str, Any]:
    """Freeze out-of-scope vs eligible SAST alerts and account for every eligible alert.

    ``gate`` has the records of the issue gate. The claims that it set aside aren't in the projection.
    """
    meta_by_id: dict[str, dict[str, Any]] = {}
    collection_excluded_ids: set[str] = set()

    if collection is not None:
        for lead in collection.leads:
            meta_by_id[lead.observation_id] = {
                "lead_family": lead.family,
                "scanner": lead.scanner,
                "rule_id": lead.rule_id,
                "path": lead.path,
                "start_line": lead.start_line,
                "reported_severity": lead.reported_severity,
                "effective_severity": lead.effective_severity,
                "assessed_severity": lead.assessed_value,
            }
        for item in collection.excluded:
            collection_excluded_ids.add(item.lead.observation_id)
            meta_by_id[item.lead.observation_id] = {
                "lead_family": item.lead.family,
                "scanner": item.lead.scanner,
                "rule_id": item.lead.rule_id,
                "path": item.lead.path,
                "start_line": item.lead.start_line,
                "reported_severity": item.lead.reported_severity,
                "effective_severity": item.lead.effective_severity,
                "assessed_severity": item.lead.assessed_value,
                "exclusion": item.reason,
                "exclusion_detail": item.detail,
            }

    if excluded_leads_doc is not None and isinstance(excluded_leads_doc.get("leads"), Sequence):
        for row in excluded_leads_doc["leads"]:
            if not isinstance(row, Mapping) or not isinstance(row.get("lead_id"), str):
                continue
            existing = meta_by_id.setdefault(row["lead_id"], {})
            for key in (
                "lead_family",
                "scanner",
                "rule_id",
                "path",
                "start_line",
                "reported_severity",
                "effective_severity",
                "assessed_severity",
                "exclusion",
                "exclusion_detail",
            ):
                if existing.get(key) is None and row.get(key) is not None:
                    existing[key] = row[key]

    pkg_menus: dict[str, list[str]] = {}
    entity_candidates_by_obs: dict[str, list[str]] = {}
    if lead_packages_doc is not None:
        raw_pkgs = lead_packages_doc.get("packages", ())
        pkg_entries: Iterable[Mapping[str, Any]]
        if isinstance(raw_pkgs, Mapping):
            pkg_entries = [
                {"package_id": str(pid), **(val if isinstance(val, Mapping) else {"lead_menu": val})}
                for pid, val in raw_pkgs.items()
            ]
        elif isinstance(raw_pkgs, Sequence):
            pkg_entries = [entry for entry in raw_pkgs if isinstance(entry, Mapping)]
        else:
            pkg_entries = ()

        for entry in pkg_entries:
            pkg_id = entry.get("package_id")
            if not isinstance(pkg_id, str) or not pkg_id:
                continue
            kind = entry.get("kind")
            if kind is not None and kind != "finding_lead":
                continue
            if isinstance(entry.get("lead_menu"), Sequence):
                ordered_ids: list[str] = []
                for item in entry["lead_menu"]:
                    if not isinstance(item, Mapping):
                        continue
                    obs_id = item.get("observation_id") or item.get("lead_id")
                    if not isinstance(obs_id, str) or not obs_id:
                        continue
                    ordered_ids.append(obs_id)
                    existing = meta_by_id.setdefault(obs_id, {})
                    for src_key, dst_key in (
                        ("lead_family", "lead_family"),
                        ("family", "lead_family"),
                        ("scanner", "scanner"),
                        ("rule_id", "rule_id"),
                        ("path", "path"),
                        ("start_line", "start_line"),
                        ("reported_severity", "reported_severity"),
                        ("effective_severity", "effective_severity"),
                        ("assessed_severity", "assessed_severity"),
                    ):
                        if existing.get(dst_key) is None and item.get(src_key) is not None:
                            existing[dst_key] = item[src_key]
                if ordered_ids:
                    pkg_menus[pkg_id] = ordered_ids
            elif isinstance(entry.get("lead_ids"), Sequence):
                ids = [str(x) for x in entry["lead_ids"] if isinstance(x, str) and x]
                if ids:
                    pkg_menus[pkg_id] = ids
            elif isinstance(entry.get("entities"), Sequence):
                for ent in entry["entities"]:
                    if isinstance(ent, str) and ent.startswith("asr:tool_observation:"):
                        entity_candidates_by_obs.setdefault(ent, []).append(pkg_id)

    raw_admission = manifest.get("admission")
    entries_by_id: dict[str, dict[str, Any]] = {}
    if isinstance(raw_admission, Sequence):
        for raw in raw_admission:
            if not isinstance(raw, Mapping):
                raise ValueError(f"manifest admission entry must be a mapping: {raw!r}")
            obs_id = _alert_id(raw)
            if obs_id in entries_by_id:
                raise ValueError(f"duplicate observation_id in manifest admission: {obs_id!r}")
            entries_by_id[obs_id] = dict(raw)
        if collection is not None:
            for item in collection.excluded:
                if item.lead.observation_id not in entries_by_id:
                    entries_by_id[item.lead.observation_id] = {
                        "lead_id": item.lead.observation_id,
                        "status": "excluded",
                        "residual_coverage": "outside_review_scope",
                        "exclusion": item.reason,
                        "exclusion_detail": item.detail,
                    }
    elif collection is not None:
        for lead in collection.leads:
            entries_by_id[lead.observation_id] = {
                "lead_id": lead.observation_id,
                "effective_severity": lead.effective_severity,
                "reported_severity": lead.reported_severity,
                "assessed_severity": lead.assessed_value,
                "status": "not_admitted",
                "reasons": [],
                "residual_coverage": (
                    FIRST_CHECK_RESIDUALS[lead.first_check]
                    if lead.first_check in FIRST_CHECK_RESIDUALS
                    else "unassessed_unknown"
                    if lead.effective_severity == "unknown"
                    else "outside_admission_policy"
                ),
            }
        for item in collection.excluded:
            entries_by_id[item.lead.observation_id] = {
                "lead_id": item.lead.observation_id,
                "status": "excluded",
                "residual_coverage": "outside_review_scope",
                "exclusion": item.reason,
                "exclusion_detail": item.detail,
            }

    excluded_records: list[ExcludedObservationRecord] = []
    eligible_entries: list[tuple[str, dict[str, Any]]] = []
    for obs_id in sorted(entries_by_id):
        entry = entries_by_id[obs_id]
        meta = meta_by_id.get(obs_id, {})
        is_excluded = (
            entry.get("status") == "excluded"
            or entry.get("residual_coverage") == "outside_review_scope"
            or bool(entry.get("exclusion"))
            or bool(entry.get("exclusion_reason"))
            or obs_id in collection_excluded_ids
        )
        if is_excluded:
            scanner = str(entry.get("scanner") or meta.get("scanner") or "(unknown)")
            rule_id = str(entry.get("rule_id") or meta.get("rule_id") or "(unknown)")
            reason = str(
                entry.get("exclusion")
                or entry.get("exclusion_reason")
                or meta.get("exclusion")
                or "outside_review_scope"
            )
            detail_raw = (
                entry.get("exclusion_detail")
                if entry.get("exclusion_detail") is not None
                else meta.get("exclusion_detail")
            )
            path_raw = entry.get("path") if entry.get("path") is not None else meta.get("path")
            line_raw = (
                entry.get("start_line")
                if entry.get("start_line") is not None
                else meta.get("start_line")
            )
            excluded_records.append(
                ExcludedObservationRecord(
                    observation_id=obs_id,
                    scanner=scanner,
                    rule_id=rule_id,
                    exclusion_reason=reason,
                    exclusion_detail=str(detail_raw) if detail_raw is not None else None,
                    path=str(path_raw) if path_raw is not None else None,
                    start_line=int(line_raw) if line_raw is not None else None,
                )
            )
        else:
            eligible_entries.append((obs_id, entry))

    # Resolve package_id and canonical_lead_id across manifest, lead_packages_doc, and lane_doc.
    pkg_by_obs: dict[str, str] = {}
    canonical_by_obs: dict[str, str] = {}
    pkgs_with_explicit_canonical: set[str] = set()

    for obs_id, entry in eligible_entries:
        pkg_id = entry.get("package_id")
        canon_id = entry.get("canonical_lead_id")
        if isinstance(pkg_id, str) and pkg_id:
            pkg_by_obs[obs_id] = pkg_id
        if isinstance(canon_id, str) and canon_id and canon_id != obs_id:
            canonical_by_obs[obs_id] = canon_id
            if isinstance(pkg_id, str) and pkg_id:
                pkg_by_obs.setdefault(canon_id, pkg_id)
                pkgs_with_explicit_canonical.add(pkg_id)

    for pkg_id, ordered_ids in sorted(pkg_menus.items()):
        for member_id in ordered_ids:
            pkg_by_obs.setdefault(member_id, pkg_id)
        if len(ordered_ids) > 1 and pkg_id not in pkgs_with_explicit_canonical:
            primary = ordered_ids[0]
            for member_id in ordered_ids[1:]:
                if member_id != primary:
                    canonical_by_obs.setdefault(member_id, primary)

    lane_accounting: dict[str, dict[str, Any]] = {}
    if lane_doc is not None and isinstance(lane_doc.get("lead_accounting"), Mapping):
        for pkg_id, leads_map in sorted(lane_doc["lead_accounting"].items()):
            if not isinstance(leads_map, Mapping):
                continue
            pkg_str = str(pkg_id)
            normalized_leads: dict[str, Any] = {}
            for lid, summary in leads_map.items():
                lid_str = str(lid)
                normalized_leads[lid_str] = (
                    summary.get("outcome") if isinstance(summary, Mapping) else summary
                )
                pkg_by_obs.setdefault(lid_str, pkg_str)
            lane_accounting[pkg_str] = normalized_leads
            if len(normalized_leads) > 1 and pkg_str not in pkgs_with_explicit_canonical and pkg_str not in pkg_menus:
                ordered = sorted(normalized_leads)
                primary = ordered[0]
                for member_id in ordered[1:]:
                    canonical_by_obs.setdefault(member_id, primary)

    for obs_id, candidates in entity_candidates_by_obs.items():
        if obs_id not in pkg_by_obs and len(candidates) == 1:
            pkg_by_obs[obs_id] = sorted(candidates)[0]

    proj_info = _normalize_projection(projection_doc)
    claims_map = proj_info[0] if proj_info is not None else {}
    cell_packages = proj_info[1] if proj_info is not None else {}
    claims_by_pkg = _claims_by_package(lane_doc, claims_map, cell_packages)
    set_aside_leads, set_aside_packages, vetted_elsewhere = _set_aside(gate, claims_map)

    manifest_lane_a_passed = (
        lane_doc is None
        and lead_packages_doc is None
        and isinstance(manifest.get("audit"), Mapping)
        and isinstance(manifest["audit"].get("lane_a"), Mapping)
        and manifest["audit"]["lane_a"].get("status") == "passed"
    )

    records: list[SastAlertRecord] = []
    for obs_id, entry in eligible_entries:
        meta = meta_by_id.get(obs_id, {})
        admitted = entry.get("status") == "admitted" or bool(entry.get("admitted"))
        lead_family = str(
            entry.get("lead_family") or entry.get("family") or meta.get("lead_family") or "(unlinked)"
        )
        scanner = str(entry.get("scanner") or meta.get("scanner") or "(unlinked)")
        rule_id = str(entry.get("rule_id") or meta.get("rule_id") or "(unknown)")
        path_val = entry.get("path") if entry.get("path") is not None else meta.get("path")
        line_val = (
            entry.get("start_line")
            if entry.get("start_line") is not None
            else meta.get("start_line")
        )
        effective_sev = str(
            entry.get("effective_severity") or meta.get("effective_severity") or "unknown"
        )
        reported_sev = str(
            entry.get("reported_severity") or meta.get("reported_severity") or effective_sev
        )
        assessed_raw = (
            entry.get("assessed_severity")
            if "assessed_severity" in entry
            else meta.get("assessed_severity")
        )
        assessed_sev = str(assessed_raw) if assessed_raw is not None else None

        set_aside = set_aside_leads.get(obs_id)
        if not admitted:
            disposition, rationale = (set_aside.disposition, set_aside.rationale) if set_aside \
                else _unadmitted_disposition(entry)
            records.append(
                SastAlertRecord(
                    observation_id=obs_id,
                    lead_family=lead_family,
                    scanner=scanner,
                    rule_id=rule_id,
                    path=str(path_val) if path_val is not None else None,
                    start_line=int(line_val) if line_val is not None else None,
                    reported_severity=reported_sev,
                    effective_severity=effective_sev,
                    assessed_severity=assessed_sev,
                    admitted=False,
                    disposition=disposition,
                    claim_ids=tuple(sorted(set_aside.claim_ids)) if set_aside else (),
                    canonical_observation_id=canonical_by_obs.get(obs_id),
                    suppression_or_rationale=rationale,
                )
            )
            continue

        canonical_id = canonical_by_obs.get(obs_id)
        is_sibling = canonical_id is not None and canonical_id != obs_id
        pkg_id = pkg_by_obs.get(obs_id) or (pkg_by_obs.get(canonical_id) if canonical_id else None)

        if pkg_id is None:
            if set_aside:
                disposition, rationale = set_aside.disposition, set_aside.rationale
            elif manifest_lane_a_passed:
                disposition = sast_incomplete_disposition(SastIncompleteReason.UNACCOUNTED)
                rationale = "lane_accounting_unavailable"
            else:
                disposition = sast_incomplete_disposition(SastIncompleteReason.PACKAGE_UNLINKED)
                rationale = "no_finding_lead_package"
            records.append(
                SastAlertRecord(
                    observation_id=obs_id,
                    lead_family=lead_family,
                    scanner=scanner,
                    rule_id=rule_id,
                    path=str(path_val) if path_val is not None else None,
                    start_line=int(line_val) if line_val is not None else None,
                    reported_severity=reported_sev,
                    effective_severity=effective_sev,
                    assessed_severity=assessed_sev,
                    admitted=True,
                    disposition=disposition,
                    canonical_observation_id=canonical_id if is_sibling else None,
                    suppression_or_rationale=rationale,
                )
            )
            continue

        pkg_outcomes = lane_accounting.get(pkg_id, {})
        outcome = pkg_outcomes.get(obs_id)
        if outcome is None and canonical_id is not None:
            outcome = pkg_outcomes.get(canonical_id)

        claim_ids_tuple: tuple[str, ...] = ()
        final_states_tuple: tuple[str, ...] = ()
        rationale_opt: str | None = None

        raw_linked: set[str] = set()
        if set_aside is None and outcome == "proposal":
            package_set_aside = set_aside_packages.get(pkg_id, _SetAside())
            raw_linked = (claims_by_pkg.get(pkg_id, set()) | vetted_elsewhere.get(pkg_id, set())
                          ) - package_set_aside.claim_ids
            if not raw_linked and package_set_aside.claim_ids:
                set_aside = package_set_aside
        if set_aside:
            disposition, rationale_opt = set_aside.disposition, set_aside.rationale
            claim_ids_tuple = tuple(sorted(set_aside.claim_ids))
        elif outcome == "proposal":
            if not raw_linked:
                disposition = sast_incomplete_disposition(SastIncompleteReason.UNACCOUNTED)
                rationale_opt = "proposal_without_linked_claim"
            elif proj_info is None:
                disposition = sast_incomplete_disposition(SastIncompleteReason.CLAIM_UNRESOLVED)
                claim_ids_tuple = tuple(sorted(raw_linked))
                rationale_opt = "claim_projection_unavailable"
            else:
                resolved_claims: dict[str, str] = {}
                missing_or_broken = False
                for cid in sorted(raw_linked):
                    if cid not in claims_map:
                        missing_or_broken = True
                        continue
                    canon_claim = _canonical_claim(cid, claims_map)
                    if canon_claim is None:
                        missing_or_broken = True
                        continue
                    resolved_claims[canon_claim] = str(claims_map[canon_claim].get("state") or "")
                claim_ids_tuple = tuple(sorted(resolved_claims or raw_linked))
                final_states_tuple = tuple(sorted(set(resolved_claims.values())))
                state_set = set(resolved_claims.values())
                if missing_or_broken or not resolved_claims or not (state_set <= RESOLVED_CLAIM_STATES):
                    disposition = sast_incomplete_disposition(SastIncompleteReason.CLAIM_UNRESOLVED)
                    unresolved_list = sorted(s for s in state_set if s not in RESOLVED_CLAIM_STATES)
                    rationale_opt = (
                        f"unresolved_claim_states:{','.join(unresolved_list)}"
                        if unresolved_list
                        else "proposal_claim_missing_or_duplicate_unresolved"
                    )
                elif is_sibling:
                    disposition = SastTerminalDisposition.LINKED_DUPLICATE.value
                    rationale_opt = (
                        f"dismissed:{','.join(final_states_tuple)}"
                        if state_set <= DISMISSING_CLAIM_STATES
                        else "clustered_with_canonical_claim"
                    )
                else:
                    disposition = SastTerminalDisposition.CLAIM.value
                    if state_set <= DISMISSING_CLAIM_STATES:
                        rationale_opt = f"dismissed:{','.join(final_states_tuple)}"
        elif outcome == "no_proposal":
            if is_sibling:
                disposition = SastTerminalDisposition.LINKED_DUPLICATE.value
                rationale_opt = "clustered_with_reviewed_no_claim"
            else:
                disposition = SastTerminalDisposition.REVIEWED_NO_CLAIM.value
                rationale_opt = "reviewed_by_red_cells_no_claim"
        elif outcome == "blocked":
            disposition = sast_incomplete_disposition(SastIncompleteReason.CELL_BLOCKED)
            rationale_opt = "red_cell_blocked"
        else:
            disposition = sast_incomplete_disposition(SastIncompleteReason.UNACCOUNTED)
            rationale_opt = (
                "red_outcome_unaccounted" if outcome == "unaccounted" else "red_outcome_missing"
            )

        records.append(
            SastAlertRecord(
                observation_id=obs_id,
                lead_family=lead_family,
                scanner=scanner,
                rule_id=rule_id,
                path=str(path_val) if path_val is not None else None,
                start_line=int(line_val) if line_val is not None else None,
                reported_severity=reported_sev,
                effective_severity=effective_sev,
                assessed_severity=assessed_sev,
                admitted=True,
                disposition=disposition,
                package_id=pkg_id,
                canonical_observation_id=canonical_id if is_sibling else None,
                claim_ids=claim_ids_tuple,
                final_claim_states=final_states_tuple,
                suppression_or_rationale=rationale_opt,
            )
        )

    assert len(records) == len(eligible_entries)
    record_ids = {rec.observation_id for rec in records}
    excluded_ids = {exc.observation_id for exc in excluded_records}
    assert len(record_ids) == len(records)
    assert len(excluded_ids) == len(excluded_records)
    assert not (record_ids & excluded_ids)

    by_scanner_raw: dict[str, list[SastAlertRecord]] = {}
    by_severity_raw: dict[str, list[SastAlertRecord]] = {}
    for rec in records:
        by_scanner_raw.setdefault(rec.scanner, []).append(rec)
        by_severity_raw.setdefault(rec.effective_severity, []).append(rec)

    by_scanner = {
        scanner: {
            "eligible": len(group),
            "admitted": sum(1 for item in group if item.admitted),
            "by_disposition": dict(sorted(Counter(item.disposition for item in group).items())),
        }
        for scanner, group in sorted(by_scanner_raw.items())
    }
    by_severity = {
        severity: {
            "eligible": len(group),
            "admitted": sum(1 for item in group if item.admitted),
            "by_disposition": dict(sorted(Counter(item.disposition for item in group).items())),
        }
        for severity, group in sorted(by_severity_raw.items())
    }

    complete_total = sum(1 for rec in records if rec.is_complete)
    set_aside_total = sum(1 for rec in records if rec.is_set_aside)
    unaccounted_disposition = sast_incomplete_disposition(SastIncompleteReason.UNACCOUNTED)

    return {
        "schema": SAST_ALERT_ACCOUNTING_SCHEMA,
        "eligible_total": len(records),
        "excluded_out_of_scope_total": len(excluded_records),
        "complete_total": complete_total,
        "set_aside_total": set_aside_total,
        "incomplete_total": len(records) - complete_total - set_aside_total,
        "unaccounted_total": sum(1 for rec in records if rec.disposition == unaccounted_disposition),
        "all_eligible_complete": all(rec.is_complete for rec in records),
        "by_disposition": dict(sorted(Counter(rec.disposition for rec in records).items())),
        "by_scanner": by_scanner,
        "by_severity": by_severity,
        "excluded_by_reason": dict(
            sorted(Counter(exc.exclusion_reason for exc in excluded_records).items())
        ),
        "repeated_patterns": _repeated_patterns(excluded_leads_doc, records),
        "alerts": [rec.to_json() for rec in records],
        "excluded_out_of_scope": [exc.to_json() for exc in excluded_records],
    }
