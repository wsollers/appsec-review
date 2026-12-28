"""Observation index shard and combined retrieval manifest publication for STRIDE threat models.

Publishes each generated STRIDE threat as a ``tool_observation`` entity inside an ``observations``
SQLite shard (``shard_id = "threat-model-stride"``) with ``ROUTING_CONTEXT`` dataset authority so
threat-model issues flow into ``scanner_correlation``, ``query_observations`` and the Lane A
candidate issue pool (``finding_lead`` packages) with zero self-proving predicates.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
from pathlib import Path
import re
from typing import Any, Iterator, Mapping, Sequence

from appsec_review.jobs.artifacts import THREAT_MODEL_DOCUMENTS, THREAT_MODEL_OBSERVATIONS
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.provenance import common_metadata
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    RetrievalGap,
    SourceLocation,
    dfd_controls,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.core import (
    materialize_attempt_input_manifest,
    resolve_context_manifest,
)
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.retrieval.dfd_guidance import bind_guidance, guidance_available
from appsec_review.runtime.units import UnitContext
from appsec_review.storage import file_sha256
from appsec_review.threat_model.contract import JOB_ID, canonical
from appsec_review.threat_model.documents import Documents, plain
from appsec_review.threat_model.index_view import DEBUG_SYMBOL_INPUT
from appsec_review.threat_model.sarif import (
    PRIORITY_TO_SEVERITY,
    STRIDE_CODE,
    STRIDE_TITLE,
    extract_cwe_ids,
    format_threat_control_summary,
    resolve_threat_spans,
    threat_rule_id,
)

SCANNER_ID = "threat-model-stride"
SHARD_ID = dfd_controls.SHARD
OBSERVATION_PAYLOAD_SCHEMA = "appsec-review/threat-model-observation/1"
PARSER_IDENTITY = "threat-model-stride-parser/3"
NORMALIZER_IDENTITY = "threat-model-stride-normalizer/1"
MAPPING_IDENTITY = "threat-model-citation-span/1"


def _control_rows(snapshot: str, threats: Sequence[Mapping[str, Any]], flows: Sequence[Mapping[str, Any]],
                  reference_pins: Mapping[str, str]) -> Iterator[dfd_controls.ControlRow]:
    """Keep each question pageable, separate from scanner leads and from flow-only context."""
    def record(subject: str, mode: str | None, key: dict, payload: dict) -> dfd_controls.ControlRow:
        row = {"schema": dfd_controls.SCHEMA, "authority": "routing_context", **payload}
        digest = hashlib.sha256(canonical({"schema": dfd_controls.SCHEMA, "snapshot": snapshot,
                                           "subject": subject, "view": row["view"], **key})).hexdigest()
        return dfd_controls.ControlRow(f"dfdc:{digest}", (subject, *row.get("flow_ids", ())), mode, row)

    for threat in threats:
        for assessment in threat.get("control_assessments", ()):
            expected = assessment["expected"]
            mode, guidance = bind_guidance(reference_pins, threat, assessment)
            yield record(threat["id"], mode, {"expected": expected}, {
                "view": "assessment", "threat_id": threat["id"], "flow_ids": threat.get("flow_ids", ()),
                "expected": {k: expected[k] for k in ("release", "release_sha256", "requirement_id")}
                if expected is not None else None,
                "unmapped_reason": assessment.get("unmapped_reason"),
                **{k: assessment[k] for k in ("state", "established", "evidence_refs", "missing_fact", "supplier_role")},
                **guidance,
            })
    for flow in flows:
        seen = set()
        for hint in flow.get("attributes", {}).get("boundary_controls", ()):
            evidence = hint.get("evidence") or ()
            citations = (evidence,) if isinstance(evidence, Mapping) else evidence
            context = {
                "context_evidence_refs": sorted({c["ref"] for c in citations if isinstance(c, Mapping)
                                                 and isinstance(c.get("ref"), str)
                                                 and re.fullmatch(r"ev:[0-9a-f]{16}", c["ref"])}),
                **{k: hint[k] for k in ("control_id", "kind") if isinstance(hint.get(k), str)},
            }
            result = record(flow["id"], None, context, {
                "view": "boundary_context", "flow_id": flow["id"], "state": "context_only", **context,
            })
            if result.record_id not in seen:
                seen.add(result.record_id)
                yield result


def _resolve_component_id(
    threat: Mapping[str, Any],
    dfd: Mapping[str, Any],
    threat_model: Mapping[str, Any],
) -> str | None:
    elements_by_id = {
        str(el["id"]): el
        for el in dfd.get("elements", ())
        if isinstance(el, Mapping) and el.get("id")
    }
    flows_by_id = {
        str(fl["id"]): fl
        for fl in dfd.get("flows", ())
        if isinstance(fl, Mapping) and fl.get("id")
    }
    for eid in threat.get("element_ids", ()):
        el = elements_by_id.get(str(eid))
        if el is not None:
            attrs = el.get("attributes")
            if isinstance(attrs, Mapping) and attrs.get("component_id"):
                return str(attrs["component_id"])
    for fid in threat.get("flow_ids", ()):
        fl = flows_by_id.get(str(fid))
        if fl is not None:
            for endpoint_key in ("destination", "source"):
                ep = elements_by_id.get(str(fl.get(endpoint_key) or ""))
                if ep is not None:
                    attrs = ep.get("attributes")
                    if isinstance(attrs, Mapping) and attrs.get("component_id"):
                        return str(attrs["component_id"])
    pieces_by_id = {
        str(pc["id"]): pc
        for pc in threat_model.get("pieces", ())
        if isinstance(pc, Mapping) and pc.get("id")
    }
    for pid in threat.get("piece_ids", ()):
        pc = pieces_by_id.get(str(pid))
        if pc is not None and pc.get("slug"):
            return f"piece:{pc['slug']}"
    return None


def verify_upstream_relations(unit: UnitContext) -> None:
    """Fail before any work if an input relation points at an entity no input holds.

    Publication refuses such a manifest, so the job would otherwise do all its work first. The
    check reuses the shard validation the later reads need anyway.
    """
    if getattr(unit.job, "input_manifest_path", None) is None:
        return
    path, sha256 = resolve_context_manifest(unit.job)
    try:
        load_verified_manifest(unit.job.run_root, path, sha256)
    except ValueError as error:
        if "relation closure mismatch" not in str(error):
            raise
        raise ValueError(
            f"an accepted input relates to an entity that is in none of this job's inputs ({error}); "
            "the job that published that entity is missing from CONSUMES or was replaced") from error


def _resolve_upstream_manifest(
    unit: UnitContext,
    target_snapshot: str,
) -> tuple[Path, str] | None:
    try:
        return resolve_context_manifest(unit.job)
    except RetrievalGap:
        pass
    upstream_handoffs = getattr(unit.job, "upstream_handoffs", None)
    if not upstream_handoffs:
        return None
    try:
        return materialize_attempt_input_manifest(
            run_root=unit.job.run_root,
            attempt_root=unit.job.attempt_root,
            run_id=unit.job.run_id,
            target_snapshot=target_snapshot,
            target_root=unit.job.target_root,
            upstream_handoffs=upstream_handoffs,
            evidence_target_snapshot=target_snapshot,
        )
    except RetrievalGap:
        return None


def publish_threat_model_observations(
    unit: UnitContext,
    documents: Documents,
    gaps: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], int]:
    """Build the ``threat-model-stride`` observation shard and combined retrieval manifest.

    Returns ``(index_identity_dict, shard_artifact_ref, manifest_artifact_ref, indexed_count)``.
    """
    dfd = plain(documents.dfd)
    tm = plain(documents.threat_model)
    ev = plain(documents.evidence)
    target_snapshot = str(unit.job.evidence_target_snapshot or unit.job.source_fingerprint)
    upstream_resolved = _resolve_upstream_manifest(unit, target_snapshot)
    threats = sorted(
        (dict(item) for item in tm.get("threats", ()) if isinstance(item, Mapping) and item.get("id")),
        key=lambda item: str(item["id"]),
    )
    threats_digest = hashlib.sha256(canonical(threats)).hexdigest()
    reference_pins = tm.get("origin", {}).get("reference_data", {})
    gap_messages = tuple(
        dict.fromkeys(
            str(g.get("detail") or g.get("reason") or g.get("code") or "").strip()
            for g in gaps
            if isinstance(g, Mapping) and str(g.get("detail") or g.get("reason") or g.get("code") or "").strip()
        )
    )
    fingerprint = index_fingerprint(
        name="observations",
        target_snapshot=target_snapshot,
        producer_artifacts=(
            {"name": "dfd.json", "sha256": hashlib.sha256(canonical(dfd)).hexdigest()},
            {"name": "threat-model.json", "sha256": hashlib.sha256(canonical(tm)).hexdigest()},
            {"name": "evidence.json", "sha256": hashlib.sha256(canonical(ev)).hexdigest()},
            {"name": "threats", "sha256": threats_digest},
            {"name": "gaps", "sha256": hashlib.sha256(canonical(gap_messages)).hexdigest()},
        ),
        tool_identity={
            "job": JOB_ID,
            "scanner": SCANNER_ID,
            "shard": SHARD_ID,
            "schema": OBSERVATION_PAYLOAD_SCHEMA,
            "dfd_controls_schema": dfd_controls.SCHEMA,
            "public_guidance_available": guidance_available(reference_pins),
        },
        parser_identity=PARSER_IDENTITY,
        normalizer_identity=NORMALIZER_IDENTITY,
        mapping_identity=MAPPING_IDENTITY,
        upstream_manifests=(upstream_resolved[1],) if upstream_resolved is not None else (),
    )

    shard_path = unit.job.output_file(
        THREAT_MODEL_OBSERVATIONS,
        f"{SHARD_ID}-{fingerprint[:16]}.sqlite",
    )
    builder = IndexBuilder(
        shard_path,
        name="observations",
        fingerprint=fingerprint,
        target_snapshot=target_snapshot,
        shard_id=SHARD_ID,
        control_rows=_control_rows(target_snapshot, threats, dfd.get("flows", ()), reference_pins),
    )

    source_entities: set[str] = set()
    indexed_count = 0

    for threat in threats:
        threat_id = str(threat["id"])
        rule_id = threat_rule_id(threat)
        stride = str(threat.get("stride") or "tampering")
        stride_code = STRIDE_CODE.get(stride, "T")
        stride_label = STRIDE_TITLE.get(stride, stride)
        priority = str(threat.get("priority") or "priority_3_standard")
        severity = PRIORITY_TO_SEVERITY.get(priority, "medium")
        cwes = extract_cwe_ids(threat.get("crosswalk"))
        mit = threat.get("mitigation")
        # The SARIF renderer may describe individual assessments. Generic scanner rows must not.
        ctrl_summary = format_threat_control_summary({"mitigation": mit,
                                                     "related_controls": threat.get("related_controls", ())})
        mit_state = str(mit.get("state") if isinstance(mit, Mapping) else "unverified") or "unverified"
        component_id = _resolve_component_id(threat, dfd, tm)

        spans = resolve_threat_spans(threat, dfd, tm, ev)
        location: SourceLocation | None = None
        source_id: LogicalIdentity | None = None
        if spans:
            primary = spans[0]
            location = SourceLocation(
                target_snapshot=target_snapshot,
                path=primary["path"],
                file_sha256=primary["file_sha256"],
                start_byte=primary["start_byte"],
                end_byte=primary["end_byte"],
                start_line=primary["start_line"],
                end_line=primary["end_line"],
                start_column=1,
                end_column=1,
                producer_location={
                    "threat_id": threat_id,
                    "ref": primary["ref"],
                    "locator": primary["locator"],
                },
                mapping_method="threat-model-citation",
                confidence=1.0,
                ambiguous=False,
            )
            source_id = LogicalIdentity.derive(
                EntityKind.SOURCE_FILE,
                target_snapshot,
                {"path": primary["path"], "sha256": primary["file_sha256"]},
            )
            if source_id.value not in source_entities:
                builder.add_entity(EntityRecord(
                    source_id,
                    primary["path"],
                    Path(primary["path"]).name,
                    primary["path"],
                    {"sha256": primary["file_sha256"]},
                    location,
                ))
                source_entities.add(source_id.value)

        observation = LogicalIdentity.derive(
            EntityKind.TOOL_OBSERVATION,
            target_snapshot,
            {"producer": SCANNER_ID, "threat_id": threat_id, "rule_id": rule_id},
        )
        message = (
            f"[{stride_code} / {stride_label}] {threat['title']} "
            f"(Controls: {ctrl_summary}) — {threat['question']}"
        )[:1024]
        payload: dict[str, Any] = {
            "schema": OBSERVATION_PAYLOAD_SCHEMA,
            "tool_id": SCANNER_ID,
            "scanner": SCANNER_ID,
            "category": "source_sast",
            "rule_id": rule_id,
            "native_rule_id": rule_id,
            "native_severity": severity.upper(),
            "reported_severity": severity,
            "severity": severity,
            "message": message,
            "title": str(threat["title"]),
            "question": str(threat["question"]),
            "threat_id": threat_id,
            "stride": stride,
            "stride_code": stride_code,
            "priority": priority,
            "mitigation_state": mit_state,
            "control_summary": ctrl_summary,
            "related_controls": list(threat.get("related_controls", ())),
            "obligations": list(threat.get("obligations", ())),
            "element_ids": list(threat.get("element_ids", ())),
            "flow_ids": list(threat.get("flow_ids", ())),
            "boundary_ids": list(threat.get("boundary_ids", ())),
            "piece_ids": list(threat.get("piece_ids", ())),
            "cwe": list(cwes),
            "cwe_ids": list(cwes),
            "rule_mapping": {"cwe": list(cwes), "stride": stride},
            "authority": "routing_context",
        }
        if component_id is not None:
            payload["component"] = component_id
        payload["common"] = common_metadata(
            payload,
            evidence_refs=(),
            payload_schema=OBSERVATION_PAYLOAD_SCHEMA,
        )

        builder.add_entity(EntityRecord(
            observation,
            threat_id,
            rule_id,
            f"{rule_id} {threat['title']} {threat['question']}",
            payload,
            location,
        ))
        if source_id is not None:
            builder.add_relation(RelationRecord(
                RelationKind.OBSERVED_AT,
                observation.value,
                source_id.value,
                True,
                1.0,
            ))
        indexed_count += 1

    coverage_status = "partial" if gap_messages else "complete"
    coverage_text = "; ".join(gap_messages[:10])[:16384] if gap_messages else None
    builder.add_coverage(SHARD_ID, coverage_status, coverage_text)
    if shard_path.exists():
        shard_sha = IndexBuilder(
            shard_path,
            name="observations",
            fingerprint=fingerprint,
            target_snapshot=target_snapshot,
            shard_id=SHARD_ID,
        ).attest_existing()
    else:
        shard_sha = builder.build()

    obs_identity = IndexIdentity(
        name="observations",
        schema="appsec-review/retrieval-index/2",
        sha256=shard_sha,
        fingerprint=fingerprint,
        relative_path=shard_path.relative_to(unit.job.run_root).as_posix(),
        producer={"job": JOB_ID, "unit": unit.unit_id, "producer": SCANNER_ID,
                  "dfd_controls_schema": dfd_controls.SCHEMA},
        gaps=gap_messages[:20],
        shard_id=SHARD_ID,
    )

    effective_target_root: Path | None = unit.job.target_root
    upstream_manifests: tuple[dict[str, str], ...] = ()
    identities: list[IndexIdentity] = []
    if upstream_resolved is not None:
        up_path, up_sha = upstream_resolved
        up_doc, _ = load_verified_manifest(unit.job.run_root, up_path, up_sha)
        # The many debug symbol shards stay out: a reader skips a manifest over its size bound, a
        # consumer of symbols declares them itself, and nothing published here points at a symbol.
        identities = [
            IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
            for item in up_doc.get("indexes", ())
            if item.get("producer", {}).get("job") not in {JOB_ID, DEBUG_SYMBOL_INPUT[0]}
        ]
        if effective_target_root is None and up_doc.get("target_root"):
            effective_target_root = Path(str(up_doc["target_root"]))
        upstream_manifests = ({
            "path": up_path.relative_to(unit.job.run_root).as_posix(),
            "sha256": up_sha,
        },)
    if effective_target_root is None:
        effective_target_root = unit.job.repository_root
    identities.append(obs_identity)

    manifest_path = unit.job.output_file(
        THREAT_MODEL_DOCUMENTS,
        f"threat-model-{unit.job.attempt_id}.json",
    )
    write_manifest(
        manifest_path,
        run_id=unit.job.run_id,
        target_snapshot=target_snapshot,
        target_root=effective_target_root,
        indexes=identities,
        upstream_manifests=upstream_manifests,
    )
    manifest_sha = file_sha256(manifest_path)
    load_verified_manifest(unit.job.run_root, manifest_path, manifest_sha)

    return (
        asdict(obs_identity),
        artifact_ref(unit.job.run_root, shard_path),
        artifact_ref(unit.job.run_root, manifest_path),
        indexed_count,
    )
