"""Optional dependency OpenVEX companion, confined to admitted producer bytes."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
import json
import re
from typing import Any
from urllib.parse import unquote

from jsonschema import Draft202012Validator

from appsec_review.indexing.store import AcceptedHandoff
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifacts import (
    DEPENDENCY_HANDOFF, LIBRARY_REACHABILITY_SUMMARY, LIBRARY_VULNERABILITIES, SCA_REACHABILITY,
)
from appsec_review.jobs.engineering_contracts import DEPENDENCY_INTELLIGENCE_HANDOFF_SCHEMA
from appsec_review.library_reachability.report import LABELS, gap_texts, grouped, purl
from appsec_review.library_reachability.score import REACHABLE

from .contracts import (
    ArtifactRef, ExportFailureReason as Reason, VerifiedInputs, canonical_bytes, parse_json_bytes,
    source_product_id,
)
from .cve_reachability import project_dependency_advisories_to_openvex
from .inputs import BoundedInputReader, _accepted, _ref, _require, _require_compatible_configurations
from .settings import OpenVexExportSettings

DEPENDENCY_JOB = "job_dependency_intelligence"
DOCUMENT_NAME = "openvex-dependencies.json"
RESULT_NAME = "openvex-dependencies-result.json"
RESULT_SCHEMA = "appsec-review/openvex-dependencies/1"


def _is_valid_purl(value: object) -> bool:
    if not isinstance(value, str) or not value.startswith("pkg:") or len(value) > 4096:
        return False
    if any(ord(ch) <= 32 or ch.isspace() for ch in value):
        return False
    if re.search(r"%(?![0-9a-fA-F]{2})", value):
        return False
    body = value[4:].split("#", 1)[0].split("?", 1)[0]
    kind, slash, path = body.partition("/")
    if not slash or not re.fullmatch(r"[A-Za-z][A-Za-z0-9.+-]*", kind):
        return False
    head, at, release = path.rpartition("@")
    pkg_path = head if (at and head and "/" not in release) else path
    if at and (not head or not release or "/" in release):
        return False
    parts = [unquote(part) for part in pkg_path.split("/")]
    return bool(parts) and not any(not part or part in {".", ".."} or "/" in part for part in parts)


def _load_dependency_bundle(
    reader: BoundedInputReader, repository_root: Path, *,
    resolved_config_sha256: str, target_snapshot: str,
) -> tuple[AcceptedHandoff, ArtifactRef, dict[str, Any], list[Any]] | None:
    accepted = _accepted(reader, DEPENDENCY_JOB, optional=True)
    if accepted is None:
        return None
    _require_compatible_configurations(
        reader, accepted.handoff.get("resolved_config_sha256"), resolved_config_sha256,
        message="dependency export configuration differs from the certified gate",
        reason=Reason.IDENTITY_CONFLICT,
    )
    outputs = accepted.handoff.get("outputs")
    _require(isinstance(outputs, Mapping), "accepted dependency handoff outputs must be an object",
             Reason.SCHEMA_INVALID, phase=reader.phase)
    assert isinstance(outputs, Mapping)
    raw_output = outputs.get("acceptance.publish_handoff")
    output: Mapping[str, Any] = raw_output if isinstance(raw_output, Mapping) else {}
    published_ref = output.get("artifact") if isinstance(output.get("artifact"), Mapping) else None
    is_modern = str(accepted.path).startswith("jobs/")
    handoff_art_tag = f".{DEPENDENCY_HANDOFF.name}."
    sca_art_tag = f".{SCA_REACHABILITY.name}."
    if published_ref is None and is_modern:
        for key in (
            f"default.{DEPENDENCY_HANDOFF.name}.dependency-intelligence-handoff.json",
            *(k for k in sorted(outputs) if handoff_art_tag in k and k.endswith(".json")),
        ):
            cand_out = outputs.get(key)
            if isinstance(cand_out, Mapping) and isinstance(cand_out.get("artifact"), Mapping):
                published_ref = cand_out["artifact"]
                break

    upstream_gaps: list[Any] = []
    raw_ref: Any = None
    if published_ref is not None:
        published = reader.json(_ref(published_ref))
        _require(
            published.get("schema") in {None, DEPENDENCY_INTELLIGENCE_HANDOFF_SCHEMA},
            "unsupported dependency handoff schema",
            Reason.SCHEMA_INVALID,
            phase=reader.phase,
        )
        _require(
            published.get("source_fingerprint") in {None, target_snapshot},
            "dependency handoff belongs to another target snapshot",
            Reason.IDENTITY_CONFLICT,
            phase=reader.phase,
        )
        raw_ref = published.get("sca_reachability")
        upstream_gaps.extend(published.get("gaps", ()))
        upstream_gaps.extend(output.get("gaps", ()))
    elif isinstance(output.get("sca_reachability"), Mapping):
        raw_ref = output["sca_reachability"]
        upstream_gaps.extend(output.get("gaps", ()))
    elif is_modern and "artifact" not in output and "sca_reachability" not in output:
        for key in (
            f"default.{SCA_REACHABILITY.name}.sca-reachability.json",
            *(k for k in sorted(outputs) if sca_art_tag in k and k.endswith(".json")),
        ):
            cand_out = outputs.get(key)
            if isinstance(cand_out, Mapping) and isinstance(cand_out.get("artifact"), Mapping):
                raw_ref = cand_out["artifact"]
                break
        if raw_ref is not None:
            attempt_rel = (accepted.handoff.get("resolving_paths") or {}).get("attempt")
            if isinstance(attempt_rel, str) and attempt_rel:
                gaps_rel = f"{attempt_rel}/gaps.jsonl"
                if (reader.root / gaps_rel).is_file():
                    raw_jsonl = reader.read(reader.pin(gaps_rel).reference)
                    for line in raw_jsonl.splitlines():
                        stripped = line.strip()
                        if stripped:
                            upstream_gaps.append(parse_json_bytes(stripped, max_bytes=65536))
    else:
        _require(False, "accepted dependency output omits its domain artifact",
                 Reason.INPUT_MISSING, phase=reader.phase)

    _require(isinstance(raw_ref, Mapping), "accepted dependency output omits SCA reachability",
             Reason.INPUT_MISSING, phase=reader.phase)
    reference = _ref(raw_ref)
    document = reader.json(reference)
    schema_path = repository_root / "docs" / "schemas" / "dependency-intelligence" / "sca-reachability.schema.json"
    Draft202012Validator(json.loads(schema_path.read_text(encoding="utf-8"))).validate(document)
    _require(document["source_fingerprint"] == target_snapshot,
             "dependency reachability belongs to another target snapshot", Reason.IDENTITY_CONFLICT,
             phase=reader.phase)
    _require(len(document["advisories"]) <= reader.settings.max_packages,
             "dependency advisory count exceeds the export bound", Reason.BOUND_EXCEEDED,
             phase=reader.phase)
    return accepted, reference, document, upstream_gaps


def read_dependency_inputs(
    reader: BoundedInputReader, repository_root: Path, *,
    resolved_config_sha256: str, target_snapshot: str,
) -> tuple[AcceptedHandoff, ArtifactRef, dict[str, Any]] | None:
    """Measure optional admitted dependency bytes in the export's shared input budget."""
    loaded = _load_dependency_bundle(
        reader, repository_root, resolved_config_sha256=resolved_config_sha256,
        target_snapshot=target_snapshot,
    )
    if loaded is None:
        return None
    accepted, reference, document, _ = loaded
    return accepted, reference, document


def library_source(verified: VerifiedInputs) -> tuple[ArtifactRef, ArtifactRef] | None:
    """The library reachability summary and rows, if the publication gate certified them."""
    bound = {}
    for row in verified.gate["bindings"]:
        for artifact in (LIBRARY_REACHABILITY_SUMMARY, LIBRARY_VULNERABILITIES):
            if row["path"].startswith(f"jobs/{artifact.job}/") and f"/out/{artifact.name}/" in row["path"]:
                bound[artifact.name] = _ref(row)
    return (bound[LIBRARY_REACHABILITY_SUMMARY.name], bound[LIBRARY_VULNERABILITIES.name]) if len(bound) == 2 else None


def _library_advisories(
    reader: BoundedInputReader, verified: VerifiedInputs,
) -> tuple[ArtifactRef | None, list[dict[str, Any]], list[dict[str, Any]]]:
    """Gate-certified known vulnerabilities of bundled libraries. Only a traced call path says "affected"; the rest stays open."""
    certified = library_source(verified)
    if certified is None:
        return None, [], []
    source, vulnerabilities = certified
    summary = reader.json(source)
    _require(summary.get("run_id") == verified.run_id, "library reachability summary belongs to another run")
    rows = [json.loads(line) for line in reader.read(vulnerabilities).splitlines()]
    advisories = []
    for group in grouped(rows):
        worst = group[0]
        traced = worst["status"] in REACHABLE and worst["confidence"] != "low"
        advisories.append({
            "advisory_id": worst["cve_id"], "cve_ids": [worst["cve_id"]], "package_name": worst["library"],
            "package_version": worst["version"], "purl": purl(worst["library"], worst["version"]), "ecosystem": "generic",
            "reachability": "call_path_reachable" if traced else "unknown",
            "call_path": (worst["example_path"] or {}).get("functions") or [], "coverage_complete": False,
            "gaps": [f"{LABELS[worst['status']]} ({worst['confidence']} confidence): {worst['reason']}"],
        })
    evidence = [item.to_json() for item in reader.inventory if item.path == source.path]
    gaps = [producer_gap(GapCode.PRODUCER_REPORTED_GAP, text, scope_id=LIBRARY_REACHABILITY_SUMMARY.job, evidence_refs=evidence)
            for text in gap_texts(summary["gaps"])]
    return source, advisories, gaps


def dependency_projection(
    run_root: Path, verified: VerifiedInputs, settings: OpenVexExportSettings,
    repository_root: Path, release: str, *, already_reproved: bool = False,
) -> tuple[dict[str, Any] | None, bytes | None]:
    if already_reproved:
        reader = BoundedInputReader(run_root, settings, seed_inventory=verified.input_inventory)
    else:
        reader = BoundedInputReader(run_root, settings)
        for reference in verified.input_inventory:
            reader.verify(reference)
    loaded = _load_dependency_bundle(
        reader, repository_root, resolved_config_sha256=verified.provenance.resolved_config_sha256,
        target_snapshot=verified.source.target_snapshot,
    )
    if loaded is None:
        return None, None
    accepted, reference, document, upstream_gaps = loaded
    evidence = next(item.to_json() for item in reader.inventory if item.path == reference.path)
    upstream_evidence = [item.to_json() for item in reader.inventory
                         if item.path in {reference.path, accepted.path}]
    gaps = []
    for gap in [*document.get("gaps", ()), *upstream_gaps]:
        if isinstance(gap, dict) and gap.get("schema") == "appsec-review/producer-gap/1":
            gaps.append(gap)
        else:
            # Legacy producer records remain lossless data in a typed gap, not invented statuses.
            reason = gap if isinstance(gap, str) else canonical_bytes(gap).decode("utf-8").rstrip("\n")
            gaps.append(producer_gap(
                GapCode.PRODUCER_REPORTED_GAP, reason, scope_id=DEPENDENCY_JOB,
                evidence_refs=upstream_evidence,
            ))
    if document.get("coverage") == "partial" and not gaps:
        gaps.append(producer_gap(
            GapCode.PRODUCER_REPORTED_GAP, "dependency reachability coverage is partial",
            scope_id=DEPENDENCY_JOB, evidence_refs=[evidence],
        ))
    # Static import/call matching has no complete executable-path coverage certificate.
    # Do not forward arbitrary coverage flags as authority for a negative VEX statement.
    advisories = []
    source_reasons = sorted({gap["reason"] for gap in gaps})
    for row in document["advisories"]:
        if not _is_valid_purl(row.get("purl")):
            gaps.append(producer_gap(
                GapCode.PROVENANCE_UNAVAILABLE,
                f"OpenVEX dependency coordinate unavailable for advisory {row['advisory_id']} "
                f"({row['package_name']}, version={row['package_version']!r}, "
                f"purl={row['purl']!r}, ecosystem={row['ecosystem']!r}); no statement emitted",
                scope_id=row["advisory_id"], evidence_refs=[evidence],
            ))
            continue
        advisory = {key: row.get(key) for key in (
            "advisory_id", "cve_ids", "aliases", "package_name", "package_version", "purl", "ecosystem")}
        advisory["reachability"] = (
            "symbol_reachable" if row["reachability"] == "symbol_reachable" and row["call_sites"] else "unknown")
        advisory["coverage_complete"] = False
        advisory["gaps"] = source_reasons
        advisories.append(advisory)
    libraries, library_advisories, library_gaps = _library_advisories(reader, verified)
    advisories += library_advisories
    gaps += library_gaps
    bundle = project_dependency_advisories_to_openvex(
        advisories, author=settings.author, role=settings.role, timestamp=verified.gate_completed_at,
        product_id=source_product_id(
            verified.source.repository_iri, verified.source.target_snapshot,
            verified.provenance.resolved_config_sha256,
        ), exporter_release=release,
        default_action_statement=settings.action_statement,
        run_has_coverage_gaps=any(row["kind"] == "gap" for row in verified.gate["limitations"])
        or bool(document.get("gaps")) or bool(upstream_gaps),
    )
    reader.reprove(skip_seeded=already_reproved)
    _require(bundle.document_bytes is None or len(bundle.document_bytes) <= settings.max_document_bytes,
             "dependency OpenVEX document exceeds its byte bound", Reason.BOUND_EXCEEDED)
    unique_gaps = {canonical_bytes(gap): gap for gap in (*gaps, *bundle.gaps)}
    gaps = [unique_gaps[key] for key in sorted(unique_gaps)]
    result = {
        "schema": RESULT_SCHEMA, "run_id": verified.run_id,
        "source": {"handoff": {"path": accepted.path, "sha256": accepted.sha256},
                   "artifact": reference.to_json(), "gate": verified.provenance.gate.to_json(),
                   **({"library_reachability": libraries.to_json()} if libraries else {})},
        "statements_by_status": bundle.statements_by_status,
        "gaps": gaps,
        "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED",
    }
    return result, bundle.document_bytes


def telemetry(result: dict[str, Any] | None) -> dict[str, Any]:
    if result is None:
        return {}
    counts = result["statements_by_status"]
    return {
        "openvex.cve_statements_by_status": dict(counts),
        "openvex.cve_total_statements": sum(counts.values()),
        "openvex.cve_coverage_gap_statements": counts["under_investigation"],
    }
