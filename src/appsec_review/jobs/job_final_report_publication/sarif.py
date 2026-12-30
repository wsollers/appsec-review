"""Project only gate-certified findings and exact, qualified protected remediation into SARIF."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Mapping

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.completion_contracts import REMEDIATION_VALIDATION_SCHEMA, verify_nonexecution_assurance
from appsec_review.jobs.review_scope_view import certified_places, certified_scope
from appsec_review.reporting.review_scope import RATING, rating_fields, with_review_scope
from appsec_review.reporting.sarif import can_locate, has_location
from appsec_review.reporting.sarif_contracts import SarifExportBundle
from appsec_review.reporting.sarif_export import export_sarif_bundle
from appsec_review.review.models import IntegrityError
from appsec_review.review.shown_places import SET_ASIDE, ShownPlaces

from .pdf import bind_dossiers

NOT_LOCATED = "the place that the other reports show first can't be written in this format, so this is the reported one"
_CHECK_DIMENSIONS = ("patch_applicability", "policy", "semantic_review", "static_checks", "build",
                     "regression_compile", "runtime_regression")
# Missing certification or unsupported required artifacts are not optional enrichment limits.
_OPTIONAL_FIX_LIMITATIONS = frozenset({
    "qualified_remediation_not_available",
    "validation_checks_do_not_qualify",
    "exact_patch_not_available",
    "patch_projection_is_not_exact",
})

#: ``severity_basis`` of a result whose finding has no final rating, by the basis in the certified view.
_SEVERITY_BASIS = {"model": "rating_before_vetting", "cvss": "cvss_before_vetting", "review": "range_after_vetting"}
_LINES = re.compile(r"([^@:][^:]*):(\d+)(?:-(\d+))?(?:@[^/]*)?")


def locator_place(locator: Any) -> tuple[dict[str, Any], bool] | None:
    """The file and lines that an evidence locator names, and whether it is a source file and not a tool artifact."""
    if not isinstance(locator, str) or not locator.strip():
        return None
    if ":asr:" in locator:
        path = _relative(locator.split(":asr:", 1)[0])
        return ({"path": path}, False) if path else None
    head = _relative(locator.split("#", 1)[0])
    if match := _LINES.fullmatch(head):
        start = int(match[2])
        return {"path": match[1], "start_line": start, "end_line": max(start, int(match[3] or start))}, True
    head = head.split("@", 1)[0].strip()
    return ({"path": head}, True) if "/" in head or "." in head else None


def _relative(path: str) -> str:
    return re.sub(r"^(?:\./)+", "", path.strip())


def _qualified_fix(run_root: Path, gate: Mapping[str, Any], dossier: Mapping[str, Any]
                   ) -> tuple[dict[str, Any] | None, str | None]:
    candidates = [row for row in dossier.get("remediation", ()) if row.get("stage") == "Validation"]
    if len(candidates) > 1:
        return None, "ambiguous_remediation_validation"
    if not candidates or candidates[0].get("status") not in {"static_checked", "build_checked"}:
        return None, "qualified_remediation_not_available"
    row = candidates[0]
    bound = {(ref["path"], ref["sha256"]) for ref in gate["bindings"]}
    reference = row.get("artifact")
    if not reference or (reference["path"], reference["sha256"]) not in bound:
        return None, "validation_not_gate_bound"
    validation = read_bound_json(run_root, reference)
    if (validation.get("schema") != REMEDIATION_VALIDATION_SCHEMA
            or validation.get("run_id") != dossier["run_id"]
            or validation.get("finding") != dossier["finding"]
            or validation.get("status") != row["status"]):
        raise IntegrityError("SARIF remediation validation differs from the certified dossier")
    verify_nonexecution_assurance(validation["assurance"])
    if set(validation["checks"]) != set(_CHECK_DIMENSIONS):
        raise IntegrityError("SARIF remediation validation has unsupported check dimensions")
    checks = {name: validation["checks"][name]["status"] for name in _CHECK_DIMENSIONS}
    if checks != {check["dimension"]: check["status"] for check in row.get("checks", ())}:
        raise IntegrityError("SARIF remediation checks differ from the certified dossier")
    required = {"patch_applicability": "passed", "policy": "passed", "static_checks": "passed",
                "semantic_review": "analyst_supported", "runtime_regression": "not_performed_by_policy"}
    if row["status"] == "build_checked":
        required["build"] = "passed"
    if any(checks.get(name) != status for name, status in required.items()):
        return None, "validation_checks_do_not_qualify"
    patch = row.get("patch")
    if not patch:
        return None, "exact_patch_not_available"
    patch_ref = patch["artifact"]
    if validation.get("patch") != patch_ref:
        raise IntegrityError("SARIF remediation patch differs from its certified validation")
    if (patch_ref["path"], patch_ref["sha256"]) not in bound:
        return None, "patch_not_gate_bound"
    original = read_bound_json(run_root, patch_ref)
    if original.get("schema") != "appsec-review/remediation-exact-patch/1":
        return None, "unsupported_patch_format"
    # Dossier code is redacted, whitespace-normalized and bounded. Never apply that altered text.
    if (patch.get("schema") != original["schema"]
            or sorted(patch["files"], key=lambda file: file["path"])
            != sorted(original["files"], key=lambda file: file["path"])):
        return None, "patch_projection_is_not_exact"
    return {"validation_status": row["status"], "files": patch["files"], "patch": dict(patch_ref),
            "validation": dict(reference), "checks": checks}, None


def chain_manifest_items(run_root: Path, gate: Mapping[str, Any]) -> list[dict[str, Any]]:
    reference = gate["capabilities"]["attack_chains"]["summary"]
    if reference is None:
        return []
    if (reference["path"], reference["sha256"]) not in {(row["path"], row["sha256"]) for row in gate["bindings"]}:
        raise IntegrityError("attack chain manifest is not bound by the accepted gate")
    manifest = read_bound_json(run_root, reference)
    if manifest.get("schema") != "appsec-review/attack-chain-manifest/1" or manifest.get("run_id") != gate["run_id"]:
        raise IntegrityError("attack chain manifest identity differs from the gate")
    by_id = {row["chain_id"]: row for row in manifest["items"]}
    for chain in gate["attachments"]["attack_chains"]:
        row = by_id.get(chain["chain_id"])
        if row is None or any(row[key] != chain[key] for key in ("status", "component_claim_ids", "artifact")):
            raise IntegrityError("attack chain manifest disagrees with the gate")
    return manifest["items"]


def _located(shown: ShownPlaces | None) -> dict[str, Any]:
    """The place of the finding, and the other ones with what a reader has to know about each.

    SARIF needs a line and doesn't take every path. If the first place can't be written, the finding stays at the dossier's place.
    """
    if shown is None or not any(place.line for place in shown.places):
        return {}
    main = next(place for place in shown.places if place.line)
    located = can_locate(main.path, main.line)
    places = [place for place in shown.places if place is not main and can_locate(place.path, place.line)]
    first = shown.first_reported_at
    others = [(place, f"Also at this place: {place.note}" if place.note else "Also at this place") for place in places]
    if first and can_locate(first.path, first.line):
        others.append((first, "First reported here" + (f". {SET_ASIDE}: {first.note}" if first.note else "")))
    return {**({"path": main.path, "start_line": main.line, "end_line": main.end_line, "symbol": main.function,
                "location_note": main.note, "location_basis": "reviewed_place"} if located else {"location_note": NOT_LOCATED}),
            "related_places": [{"path": place.path, "start_line": place.line, "end_line": place.end_line, "text": text}
                               for place, text in others]}


def _severity(package: Mapping[str, Any]) -> dict[str, Any]:
    """The final rating, or else the one of the certified view with a note that says what it is."""
    block = package["ship_block"]
    rating = package.get(RATING)
    if not rating:
        floor = None if block["technical_severity"] else block.get("technical_severity_floor")
        if floor is None:
            return {"severity": block["technical_severity"], "severity_basis": "final_rating"}
        # A view from an older gate job has no rating for it, but the policy knows the lowest one that is possible.
        return {"severity": floor, "severity_basis": "lowest_possible_after_vetting",
                "severity_note": f"Lowest severity that is possible after vetting: {floor}; not a final rating."}
    return {"severity": rating["severity"], "severity_basis": _SEVERITY_BASIS[rating["basis"]],
            "severity_note": " ".join(f"{label}: {text}." for label, text in rating_fields(package))}


def _location(dossier: Mapping[str, Any], place: Mapping[str, Any] | None) -> dict[str, Any]:
    """The first usable place, and where it is from. Without one it is the first place as recorded, if any."""
    cited = [locator_place(row.get("locator")) for row in dossier.get("evidence") or () if row.get("kind") == "supports"]
    places = [*(("dossier_source", source) for source in dossier.get("sources") or ()),
              *(("cited_evidence", found[0]) for found in cited if found and found[1]),
              *([("issue_gate", place)] if place else ())]
    rows = [{**{key: row.get(key) for key in ("path", "start_line", "end_line")}, "location_basis": basis}
            for basis, row in places]
    return next((row for row in rows if has_location(row)), rows[0] if rows else {})


def gate_sarif(run_root: Path, gate: Mapping[str, Any], report: Mapping[str, Any]) -> SarifExportBundle:
    scope = certified_scope(run_root, gate)
    issue_places = {row["finding_package_id"]: row["place"] for row in (scope or {}).get("findings") or ()}
    rated = with_review_scope(report, scope)
    dossiers = bind_dossiers(run_root, report, gate["bindings"])
    by_finding = {row.finding["finding_package_id"]: row.document for row in dossiers
                  if row.document and row.kind == "confirmed_finding"}
    shown = certified_places(run_root, gate)
    findings = []
    limitations = []
    gaps = [
        producer_gap(GapCode.PRODUCER_REPORTED_GAP, row["statement"], scope_id=row["limitation_id"])
        for row in report["limitations"] if row["kind"] == "gap"
    ]
    for package in sorted(rated["findings"], key=lambda row: row["finding_package_id"]):
        dossier = by_finding.get(package["finding_package_id"]) or {}
        finding = {
            "finding_package_id": package["finding_package_id"],
            "claim_id": package["claim_id"],
            "title": package["title"],
            **_severity(package),
            "cwe": dossier.get("weakness_cwe"),
            "security_predicate": dossier.get("security_predicate"),
            **_location(dossier, issue_places.get(package["finding_package_id"])),
            **_located(shown.get(package["claim_id"])),
        }
        if dossier:
            identity = package["finding_package_id"]
            # DP-01 deliberately removed invented timelines. No admitted producer supplies ordered paths.
            limitations.append({
                "finding_id": identity, "capability": "codeFlows",
                "reason": f"sarif_codeflow_omitted:{identity}:ordered_trace_not_in_accepted_dossier_contract",
            })
            fix, reason = _qualified_fix(run_root, gate, dossier)
            if fix is not None:
                finding["exact_remediation"] = fix
            else:
                message = f"sarif_fix_omitted:{identity}:{reason}"
                if reason in _OPTIONAL_FIX_LIMITATIONS:
                    limitations.append({"finding_id": identity, "capability": "fixes", "reason": message})
                else:
                    gaps.append(producer_gap(GapCode.PRODUCER_REPORTED_GAP, message))
        findings.append(finding)
    return export_sarif_bundle(
        findings, run_id=report["run_id"],
        upstream_gaps=sorted(gaps, key=lambda row: (row["reason"], row["scope_id"] or "")),
        optional_capability_limitations=limitations,
    )
