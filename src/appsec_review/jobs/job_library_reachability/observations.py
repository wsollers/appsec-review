"""The rows of the analysis as observation records, one per CVE and library version."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from appsec_review.jobs.job_dependency_intelligence.native_advisories import (
    CATEGORY_DIAGNOSTIC, CATEGORY_VULNERABILITY, RECORD_KIND_FINDING, RECORD_KIND_SUMMARY,
)
from appsec_review.library_reachability.report import grouped, purl
from appsec_review.library_reachability.score import NOT_IN_BINARY, PRESENT, REACHABLE

RECORD_SCHEMA = "appsec-review/library-reachability-observation/1"
SHARD_ID = TOOL_ID = "library-reachability"
#: Only these are leads. A code pattern that is absent or a function no binary has is a diagnostic.
LEADS = frozenset((*REACHABLE, PRESENT))
_MAX_BINARIES = 64


def records(rows: Iterable[Mapping[str, Any]], feeds: object) -> list[dict[str, Any]]:
    """Payloads with the native identity the shard derives its entity id from."""
    found = []
    for group in grouped(rows):
        worst, score = group[0], group[0]["score"]
        library, version, cve = worst["library"], worst.get("version"), worst["cve_id"]
        subject, lead = f"{library}@{version or 'unknown'}", worst["status"] in LEADS
        severity = str(score.get("severity") or "unknown").lower()
        artifact = {"name": library, "version": version, "purl": purl(library, version)}
        places = [{"binary": row["binary"] or NOT_IN_BINARY, "role": row.get("binary_role"), "linkage": row["linkage"], "status": row["status"],
                   "confidence": row["confidence"], "row": row["id"]} for row in group]
        observation: dict[str, Any] = {
            "status": worst["status"], "reason": worst["reason"], "binaries": places[:_MAX_BINARIES], "binaries_total": len(places),
            "vulnerable_functions": (worst.get("vulnerable") or {}).get("functions") or [], "example_path": worst.get("example_path"),
            "epss": score.get("epss"), "cvss_environmental": score.get("cvss_environmental")}
        if lead:
            observation["matches"] = [{"artifact": artifact, "vulnerability": {"id": cve, "severity": severity}}]
        payload = {
            "schema": RECORD_SCHEMA, "record_kind": RECORD_KIND_FINDING if lead else RECORD_KIND_SUMMARY,
            "category": CATEGORY_VULNERABILITY if lead else CATEGORY_DIAGNOSTIC, "tool_id": TOOL_ID, "scanner_identity": TOOL_ID,
            "capability": "library-reachability", "match_basis": "library_version_and_code", "rule_id": cve, "native_rule_id": cve, "advisory_id": cve,
            "severity": severity, "native_severity": score.get("severity"), "cvss_score": score.get("cvss_base"),
            "cvss_version": score.get("cvss_version"), "cvss_vector": score.get("cvss_vector"), "data_source": score.get("cvss_source"),
            "description": worst.get("description"), "known_exploited": bool((score.get("kev") or {}).get("listed")),
            "message": f"{cve} in {subject}: {worst['status']} ({worst['confidence']} confidence); {worst['reason']}"[:512],
            "subject": subject, "package_name": library, "package_version": version, "purl": artifact["purl"], "confidence": worst["confidence"],
            "provenance": {"feeds": feeds}, "observation": observation, "gaps": list(worst.get("confidence_limits") or ())}
        found.append({"identity_key": {"lookup": TOOL_ID, "component": subject, "cve": cve}, "native_id": f"{subject}:{cve}:{TOOL_ID}"[:512],
                      "name": cve, "text": payload["message"], "payload": payload})
    return found
