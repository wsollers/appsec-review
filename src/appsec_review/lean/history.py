"""Compare explicitly declared metadata, never Lean terms or target source."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from graphlib import TopologicalSorter
import re
from typing import Any

from appsec_review.storage.atomic import canonical_json_sha256


@dataclass(frozen=True, slots=True)
class Assumption:
    id: str
    scope: str
    owner: str
    revision: str
    evidence_status: str
    evidence_ref: str | None = None


@dataclass(frozen=True, slots=True)
class Declaration:
    id: str
    revision: str
    law_id: str
    module: str
    assumptions: tuple[str, ...]
    depends_on: tuple[str, ...]
    previous_sha256: str | None = None


def _text(value: object, field: str, limit: int = 128) -> str:
    if (not isinstance(value, str) or not value or value.strip() != value
            or not value.isprintable() or len(value) > limit):
        raise ValueError(f"invalid Lean history {field} (expected 1..{limit} printable characters)")
    return value


def _refs(value: object, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > 256:
        raise ValueError(f"Lean history {field} must be an array of at most 256 IDs")
    ids = tuple(sorted(_text(item, field) for item in value))
    if len(set(ids)) != len(ids):
        raise ValueError(f"duplicate Lean history {field} reference")
    return ids


def _rows(value: object, required: set[str], optional: str) -> list[Mapping[str, Any]]:
    if not isinstance(value, list) or len(value) > 256:
        raise ValueError("Lean history requires arrays of at most 256 records")
    rows: dict[str, Mapping[str, Any]] = {}
    for row in value:
        if not isinstance(row, Mapping) or set(row) - {optional} != required:
            raise ValueError(f"Lean history requires {sorted(required)} and optional {optional}")
        key = _text(row["id"], "id")
        if key in rows:
            raise ValueError(f"duplicate Lean history ID: {key}")
        rows[key] = row
    return [rows[key] for key in sorted(rows)]


@dataclass(frozen=True, slots=True)
class HistorySettings:
    enabled: bool
    assumptions: tuple[Assumption, ...]
    declarations: tuple[Declaration, ...]

    @classmethod
    def from_mapping(cls, settings: Mapping[str, Any]) -> HistorySettings:
        if set(settings) != {"enabled", "assumptions", "declarations"} or type(settings["enabled"]) is not bool:
            raise ValueError("Lean history requires boolean enabled, assumptions and declarations")
        assumptions = []
        for row in _rows(settings["assumptions"], {"id", "scope", "owner", "revision", "evidence_status"},
                         "evidence_ref"):
            status = row["evidence_status"]
            if status not in ("provided", "missing", "unknown") or (status == "provided") != ("evidence_ref" in row):
                raise ValueError("evidence_status must be provided (with evidence_ref), missing or unknown")
            assumptions.append(Assumption(
                row["id"], _text(row["scope"], "scope", 1024), _text(row["owner"], "owner"),
                _text(row["revision"], "revision"), status,
                _text(row["evidence_ref"], "evidence_ref", 512) if status == "provided" else None,
            ))
        declarations = {}
        for row in _rows(settings["declarations"], {"id", "revision", "law_id", "module", "assumptions", "depends_on"},
                         "previous_sha256"):
            previous = row.get("previous_sha256")
            if "previous_sha256" in row and not re.fullmatch("[0-9a-f]{64}", _text(previous, "previous_sha256")):
                raise ValueError("previous_sha256 must be a lowercase SHA-256 digest")
            declarations[row["id"]] = Declaration(
                row["id"], _text(row["revision"], "revision"), _text(row["law_id"], "law_id", 64),
                _text(row["module"], "module"), _refs(row["assumptions"], "assumptions"),
                _refs(row["depends_on"], "depends_on"), previous,
            )
        if settings["enabled"] and not declarations:
            raise ValueError("enabled Lean history requires at least one authored declaration")
        # Unknown references are reportable gaps, but cycles have no incremental ordering.
        graph = TopologicalSorter({key: entry.depends_on for key, entry in declarations.items()})
        ordered = tuple(declarations[key] for key in graph.static_order() if key in declarations)
        return cls(settings["enabled"], tuple(assumptions), ordered)


def history(settings: HistorySettings, summary: Mapping[str, Any] | None,
            coverage: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Hash only the selected law, its linked excerpts and the declared dependency closure."""
    assumptions = {a.id: a for a in settings.assumptions}
    laws: dict[str, dict[str, Any]] = {}
    excerpts: dict[str, list[str]] = {}
    if coverage is not None:
        for law in coverage["laws"]:
            if law["law_id"] in laws:
                raise ValueError(f"ambiguous Lean baseline law: {law['law_id']}")
            laws[law["law_id"]] = law
        for file in coverage["files"]:
            identity = canonical_json_sha256({key: file[key] for key in (
                "path", "expected_sha256", "observed_sha256", "excerpt_verified", "modeled_line_ranges",
                "model_fidelity", "coverage_status",
            )})
            for law_id in file["laws"]:
                excerpts.setdefault(law_id, []).append(identity)

    rows: dict[str, dict[str, Any]] = {}
    for declaration in settings.declarations:
        inputs = asdict(declaration)
        previous = inputs.pop("previous_sha256")
        inputs["assumptions"] = list(declaration.assumptions)
        inputs["depends_on"] = list(declaration.depends_on)
        missing: list[str] = []
        unknown: list[str] = []
        stale: list[str] = []
        law = laws.get(declaration.law_id)
        if summary is None or coverage is None or "not_applicable" in (summary["status"], coverage["status"]):
            missing.append("baseline")
        elif (summary["status"] != "verified" or coverage["status"] != "available"
              or not summary["toolchain"] or not summary["package_name"]):
            unknown.append("baseline")
        elif law is None or declaration.module not in law["lean_modules"]:
            missing.append("law/module")
        for ref in declaration.assumptions:
            assumption = assumptions.get(ref)
            if assumption is None or assumption.evidence_status == "missing":
                missing.append(f"assumption:{ref}")
            elif assumption.evidence_status == "unknown":
                unknown.append(f"assumption:{ref}")
        fingerprint = None
        complete = not missing and not unknown
        for ref in declaration.depends_on:
            dependency = rows.get(ref)
            if dependency is None or dependency["state"] == "missing":
                missing.append(f"dependency:{ref}")
            elif dependency["state"] == "unknown":
                unknown.append(f"dependency:{ref}")
            elif dependency["state"] == "stale":
                stale.append(f"dependency:{ref}")
            if dependency is None or dependency["sha256"] is None:
                complete = False
        if complete and summary is not None and law is not None:
            fingerprint = canonical_json_sha256({
                "version": 1, "declaration": inputs,
                "assumptions": [asdict(assumptions[ref]) for ref in declaration.assumptions],
                "dependencies": {ref: rows[ref]["sha256"] for ref in declaration.depends_on},
                "package": summary["package_name"], "toolchain": summary["toolchain"],
                "law_summary": law["summary"], "excerpts": sorted(excerpts.get(declaration.law_id, ())),
            })
            if previous is None:
                unknown.append("no previous digest")
            elif fingerprint != previous:
                stale.append("digest changed")
        state = "missing" if missing else "stale" if stale else "unknown" if unknown else "current"
        rows[declaration.id] = {**inputs, "previous_sha256": previous, "sha256": fingerprint,
                                "state": state, "reasons": missing + stale + unknown}
    return [rows[key] for key in sorted(rows)]
