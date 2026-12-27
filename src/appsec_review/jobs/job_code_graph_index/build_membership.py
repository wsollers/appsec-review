"""Which first-party files the build behind a native CodeQL scope compiled or included.

The plan gives two builds with one source root the same files, so the plan cannot say which of them
a build read. The source archive of the scope's CodeQL database can: the extractor puts every
compiled source and every included header there. The archive is a folder with no published digest,
so its file list counts only while it matches the numbers in the accepted CodeQL summary.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import CODEQL_DATABASE
from appsec_review.runtime.artifacts import resolve_artifact_inputs, sanitize_instance_slug

BUILD_MEMBERSHIP_RULE = "graph-build-membership/1"
COMPILED, NOT_COMPILED, UNKNOWN = "compiled", "not_compiled", "unknown"
NOT_COMPILED_GAP = "not_compiled_by_build: the build neither compiled this file nor included it as a header"
_NOT_SUPPLIED = "no list of the files the build compiled was supplied"


def build_memberships(run_root: Path, source_fingerprint: str, scopes: Iterable[Mapping[str, Any]],
                      summary: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Per planned native scope, the plan files its build read and the build unit, or why they are unknown."""
    recorded: dict[str, list[Mapping[str, Any]]] = {}
    for row in (summary or {}).get("scopes") or ():
        if isinstance(row, Mapping) and isinstance(row.get("source_coverage"), Mapping):
            recorded.setdefault(str(row.get("scope_id")), []).append(row["source_coverage"])
    folders = {item.instance: item.path for item in resolve_artifact_inputs(run_root, CODEQL_DATABASE)}
    units: dict[str, set[str]] | None = None
    memberships: dict[str, dict[str, Any]] = {}
    for scope in scopes:
        scope_id, unit = str(scope["scope_id"]), scope.get("build_unit_id")
        if scope.get("mode") == "imported":
            if units is None:
                units = _captured_units(run_root, source_fingerprint)
            found = units.get(str(scope.get("external_database_id") or ""), set())
            unit = next(iter(found)) if len(found) == 1 else None
        compiled, reason = _compiled_files(scope, folders.get(sanitize_instance_slug(scope_id)),
                                           recorded.get(scope_id, []))
        memberships[scope_id] = {
            "rule": BUILD_MEMBERSHIP_RULE, "compiled": compiled, "reason": reason,
            "build_unit_id": unit if isinstance(unit, str) and unit else None}
    return memberships


def file_membership(membership: Mapping[str, Any] | None, path: str) -> str:
    compiled = (membership or {}).get("compiled")
    if compiled is None:
        return UNKNOWN
    return COMPILED if path in compiled else NOT_COMPILED


def membership_gaps(membership: Mapping[str, Any] | None, family: str, counts: Mapping[str, int]) -> list[str]:
    gaps = []
    if counts.get(NOT_COMPILED):
        gaps.append(f"syntactic_not_compiled: {counts[NOT_COMPILED]} tree-sitter {family} fact(s) are in first-party "
                    "files this build did not compile and are not direct-eligible")
    if counts.get(UNKNOWN):
        reason = str((membership or {}).get("reason") or _NOT_SUPPLIED)
        gaps.append(f"build_membership_unknown: {counts[UNKNOWN]} tree-sitter {family} fact(s) may be in files this "
                    f"build did not compile: {reason}")
    return gaps


def _compiled_files(scope: Mapping[str, Any], folder: Path | None,
                    recorded: list[Mapping[str, Any]]) -> tuple[list[str] | None, str | None]:
    from appsec_review.jobs.job_codeql_analysis.source_coverage import target_files_in_database

    if scope.get("mode") not in {"manual", "imported"}:
        return None, "its CodeQL database does not come from a build"
    if folder is None:
        return None, "its CodeQL database was not published"
    prefix = scope.get("external_source_prefix")
    held, problem = target_files_in_database(
        folder / "database", (str(item["path"]) for item in scope.get("files", ())),
        source_prefix=prefix if isinstance(prefix, str) else None, recorded=recorded)
    if problem is None and not held:
        problem = "its CodeQL database holds none of the scope's source files"
    return (None, problem) if problem else (sorted(held), None)


def _captured_units(run_root: Path, source_fingerprint: str) -> dict[str, set[str]]:
    """Captured CodeQL database ids and the accepted build units that captured them."""
    from appsec_review.jobs.job_language_build import load_accepted_language_build

    accepted = accepted_handoff(run_root, "job_language_build")
    if accepted is None or (accepted.handoff.get("source_fingerprint")
                            or accepted.handoff.get("target_snapshot")) != source_fingerprint:
        return {}
    try:
        receipts = load_accepted_language_build(run_root, required=False).get("receipts") or ()
    except (OSError, ValueError):
        return {}
    units: dict[str, set[str]] = {}
    for receipt in receipts:
        if not isinstance(receipt, Mapping):
            continue
        captured, unit = receipt.get("captured_codeql_database"), receipt.get("build_unit_id")
        if isinstance(captured, Mapping) and isinstance(unit, str) and unit:
            units.setdefault(str(captured.get("id") or unit), set()).add(unit)
    return units
