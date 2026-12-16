"""Risk-first candidate ordering for remediation planning (T-174).

Orders confirmed findings by risk tier rather than alphabetical ``finding_id`` so capped runs
always remediate critical, high, chain-elevated and reachable medium findings before lower-risk
items, with deterministic tie-breaking by ``finding_id`` and ``claim_id``.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import math
from typing import Any

PRIORITY_RANKING_SCHEMA = "appsec-review/remediation-priority-ranking/2"

_VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "informational"})
_AUTHORITATIVE_SEVERITY_PROVIDERS = frozenset({"application_risk_matrix", "application_risk_matrix/3"})


def _clean_severity(raw: Any) -> str | None:
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm in _VALID_SEVERITIES:
            return norm
    return None


def _scores_technical_severity(finding: Mapping[str, Any]) -> str | None:
    scores = finding.get("scores")
    if not isinstance(scores, Sequence) or isinstance(scores, (str, bytes)):
        return None
    authoritative: list[str] = []
    fallback: list[str] = []
    for entry in scores:
        if not isinstance(entry, Mapping):
            continue
        dim = entry.get("technical_severity")
        rating = _clean_severity(dim.get("rating") if isinstance(dim, Mapping) else dim)
        if rating is None:
            continue
        provider = entry.get("provider")
        if isinstance(provider, Mapping) and (
            provider.get("implementation") in _AUTHORITATIVE_SEVERITY_PROVIDERS
            or provider.get("id") in _AUTHORITATIVE_SEVERITY_PROVIDERS
            or (isinstance(dim, Mapping) and dim.get("scale") in _AUTHORITATIVE_SEVERITY_PROVIDERS)
        ):
            authoritative.append(rating)
        else:
            fallback.append(rating)
    if authoritative and len(set(authoritative)) == 1:
        return authoritative[0]
    if not authoritative and fallback and len(set(fallback)) == 1:
        return fallback[0]
    return None


def _normalized_severity(finding: Mapping[str, Any]) -> str:
    if "ship_block" in finding and finding["ship_block"] is not None:
        block = finding["ship_block"]
        if not isinstance(block, Mapping):
            return "unknown"
        rated = _clean_severity(block.get("technical_severity"))
        if rated is not None:
            return rated
        missing_factors = block.get("missing_factors")
        if (
            block.get("technical_severity") is None
            and isinstance(missing_factors, Sequence)
            and not isinstance(missing_factors, (str, bytes))
            and "unscored_independent_club_finding" in missing_factors
        ):
            scored = _scores_technical_severity(finding)
            if scored is not None:
                return scored
        # The accepted policy rating is authoritative, including when it is unrated.
        return "unknown"
    if "scores" in finding:
        scored = _scores_technical_severity(finding)
        if scored is not None:
            return scored
    for key in ("technical_severity", "severity", "standalone_severity"):
        rated = _clean_severity(finding.get(key))
        if rated is not None:
            return rated
    return "unknown"


def _composed_severity(finding: Mapping[str, Any]) -> str | None:
    return _clean_severity(finding.get("composed_severity"))


def _is_chain_elevated(finding: Mapping[str, Any], standalone: str, composed: str | None) -> bool:
    if bool(finding.get("chain_elevated")):
        return True
    if composed in {"critical", "high"} and standalone not in {"critical"}:
        if composed == "critical" or standalone != "high":
            return True
    for key in ("attack_chains", "attack_chain_ids", "chain_ids"):
        chain_ids = finding.get(key)
        if isinstance(chain_ids, Sequence) and not isinstance(chain_ids, (str, bytes)) and len(chain_ids) > 0:
            if standalone in {"medium", "low"}:
                return True
    return False


def _is_reachable(finding: Mapping[str, Any]) -> bool | None:
    if "reachable" in finding and isinstance(finding["reachable"], bool):
        return finding["reachable"]
    reach = finding.get("reachability")
    if isinstance(reach, str):
        if reach.strip().lower() in {"reachable", "confirmed", "verified"}:
            return True
        if reach.strip().lower() == "unreachable":
            return False
    return None


def _numeric_score(finding: Mapping[str, Any]) -> float:
    if "scores" in finding:
        # Accepted score dimensions have independent, provider-labelled scales and are never combined.
        # Only an explicit single-scale remediation_priority value in [0, 100] breaks same-tier ties.
        scores = finding.get("scores")
        if isinstance(scores, Sequence) and not isinstance(scores, (str, bytes)):
            priority_values: list[tuple[str, float]] = []
            saw_invalid_priority = False
            for entry in scores:
                if not isinstance(entry, Mapping):
                    continue
                rp = entry.get("remediation_priority")
                if rp is None:
                    continue
                if not isinstance(rp, Mapping):
                    saw_invalid_priority = True
                    break
                scale_name = rp.get("scale")
                val = rp.get("value")
                if not isinstance(scale_name, str) or not scale_name.strip():
                    saw_invalid_priority = True
                    break
                if val is None:
                    continue
                if (
                    not isinstance(val, (int, float))
                    or isinstance(val, bool)
                    or not math.isfinite(val)
                    or not 0.0 <= float(val) <= 100.0
                ):
                    saw_invalid_priority = True
                    break
                priority_values.append((scale_name.strip(), float(val)))
            if not saw_invalid_priority and priority_values and len({s for s, _ in priority_values}) == 1:
                return max(v for _, v in priority_values)
        return 0.0
    for key in ("score", "risk_score", "priority_score", "cvss_score"):
        val = finding.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
            return max(0.0, min(100.0, float(val)))
    scoring = finding.get("scoring")
    if isinstance(scoring, Mapping):
        for key in ("score", "risk_score", "composite_score"):
            val = scoring.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
                return max(0.0, min(100.0, float(val)))
    return 0.0


def _finding_identifier(finding: Mapping[str, Any]) -> str:
    for key in ("finding_id", "finding_package_id"):
        val = finding.get(key)
        if isinstance(val, str) and val:
            return val
    return ""


def finding_risk_sort_key(finding: Mapping[str, Any]) -> tuple[int, float, str, str]:
    """Compute deterministic risk-first sort key:

    0: critical (standalone)
    1: high (standalone)
    2: chain-elevated priority (including accepted medium/low chain participants)
    3: reachable medium
    4: medium without explicit confirmed reachability
    5: low
    6: informational
    7: unknown severity (unrated, not informational)
    Within each tier: descending scalar score if supplied, then ascending finding and claim identity.
    Accepted projections carry no scalar score: their separate score dimensions remain uncombined.
    """
    standalone = _normalized_severity(finding)
    composed = _composed_severity(finding)
    chain_elevated = _is_chain_elevated(finding, standalone, composed)
    reachable = _is_reachable(finding)
    score = _numeric_score(finding)

    if standalone == "critical":
        tier = 0
    elif standalone == "high":
        tier = 1
    elif chain_elevated:
        tier = 2
    elif standalone == "medium" and reachable:
        tier = 3
    elif standalone == "medium":
        tier = 4
    elif standalone == "low":
        tier = 5
    elif standalone == "informational":
        tier = 6
    else:
        tier = 7

    raw_state = finding.get("state")
    if isinstance(raw_state, str) and raw_state.strip().lower() not in {"", "confirmed"}:
        tier += 8

    finding_id = _finding_identifier(finding)
    claim_id = str(finding.get("claim_id") or "")
    return (tier, -score, finding_id, claim_id)


def rank_findings_risk_first(findings: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Return ``findings`` sorted in strict risk-first order."""
    return sorted(findings, key=finding_risk_sort_key)


def build_priority_ranking_record(
    ranked_findings: Sequence[Mapping[str, Any]],
    *,
    max_candidates: int,
) -> dict[str, Any]:
    """Build a ranking with unrated severity and unestablished reachability retained explicitly."""
    cap = max(1, int(max_candidates))
    items: list[dict[str, Any]] = []
    for idx, finding in enumerate(ranked_findings, start=1):
        standalone = _normalized_severity(finding)
        composed = _composed_severity(finding)
        chain_elevated = _is_chain_elevated(finding, standalone, composed)
        reachable = _is_reachable(finding)
        score = _numeric_score(finding)
        finding_pkg_id = _finding_identifier(finding) or None
        claim_id = finding.get("claim_id")
        claim_id = claim_id if isinstance(claim_id, str) and claim_id.strip() else None
        gaps = []
        if standalone == "unknown":
            gaps.append("severity_missing_or_unrated")
        if reachable is None:
            gaps.append("reachability_not_established")
        if finding_pkg_id is None:
            gaps.append("finding_identity_missing")
        if claim_id is None:
            gaps.append("claim_identity_missing")
        items.append({
            "rank": idx,
            "finding_package_id": finding_pkg_id,
            "claim_id": claim_id,
            "severity": standalone,
            "composed_severity": composed,
            "chain_elevated": chain_elevated,
            "reachable": reachable,
            "score": round(score, 4),
            "selected": idx <= cap,
            "gaps": gaps,
        })
    selected_count = sum(1 for item in items if item["selected"])
    return {
        "schema": PRIORITY_RANKING_SCHEMA,
        "max_candidates": cap,
        "total_confirmed": len(items),
        "selected_count": selected_count,
        "capped_count": len(items) - selected_count,
        "items": items,
    }


__all__ = [
    "PRIORITY_RANKING_SCHEMA",
    "build_priority_ranking_record",
    "finding_risk_sort_key",
    "rank_findings_risk_first",
]
