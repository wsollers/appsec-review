"""Artifact and index-shard inventory for one review run.

The inventory is derived from the registered ``Job.produces`` ``Artifact`` descriptors, completed
``jobs/<job_id>/<instance>/current/`` instances, and published retrieval/OWASP index shards.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any

from appsec_review.indexing.derive import says_nothing_mapped
from appsec_review.indexing.store import AcceptedHandoff, digest, shard_key, shard_summary
from appsec_review.storage import canonical_json, file_sha256
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import validation_scope

if TYPE_CHECKING:
    from appsec_review.runtime.artifacts import Artifact


ROW_SCHEMA = "appsec-review/dataset-inventory-row/1"
INVENTORY_SCHEMA = "appsec-review/dataset-inventory/1"
AUDIT_SCHEMA = "appsec-review/dataset-audit/1"
RUNTIME = "runtime"
_STATE_ORDER = {"complete": 0, "partial": 1, "stale": 2, "unavailable": 3}
_TRUNCATION = re.compile(r"(?i)truncat|bound reached|limit reached|over bound|exceed")


def compile_glob(pattern: str) -> re.Pattern[str]:
    """Translate a run-relative glob: ``*`` stays inside one segment, ``**`` crosses segments."""
    parts: list[str] = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("**/", index):
            parts.append("(?:.*/)?")
            index += 3
        elif pattern.startswith("**", index):
            parts.append(".*")
            index += 2
        elif pattern[index] == "*":
            parts.append("[^/]*")
            index += 1
        else:
            parts.append(re.escape(pattern[index]))
            index += 1
    return re.compile("".join(parts))


def dataset_id(run_id: str, job_id: str, step: str, scope: str, output_kind: str) -> str:
    return "ds:" + digest({"run": run_id, "job": job_id, "step": step, "scope": scope, "kind": output_kind})


def _status_class(job_ran: bool, statuses: Sequence[str]) -> tuple[str, str]:
    if not job_ran:
        return "not_run", "job has no completed instance in this run (disabled or outside the executed graph)"
    upper = [value.upper() for value in statuses]
    if any("TIMEOUT" in value or "TIMED_OUT" in value for value in upper):
        return "timed_out", "producing step timed out"
    if any(value in {"FAILED", "BLOCKED", "GAP", "UNAVAILABLE", "BLOCKED_BY_COMPILE", "INVALID_COMPILE_DATABASE"}
           for value in upper):
        return "failed", "producing step reported " + ", ".join(sorted(set(statuses)))
    if any(value == "SKIPPED_POLICY" for value in upper):
        return "disabled", "producing step was skipped by configured policy"
    if any(value in {"NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED"} for value in upper):
        return "skipped", "producing step was not applicable to this target"
    if any(value in {"COMPLETED_WITH_GAPS", "PARTIAL"} for value in upper):
        return "failed", "producing step reported " + ", ".join(sorted(set(statuses)))
    return "not_emitted", "producing job completed without emitting this optional artifact"


def truncation_count(gaps: Sequence[str]) -> int:
    """How many of these gaps say that something was cut at a limit."""
    return sum(1 for gap in gaps if _TRUNCATION.search(gap))


def _shard_coverage(summary: Mapping[str, Any], shard: Mapping[str, Any]) -> dict[str, Any]:
    rows = summary["coverage"]
    state = max((row["status"] for row in rows), key=lambda value: _STATE_ORDER.get(value, 1), default=None)
    gaps = [str(row["gap"])[:300] for row in rows if row["gap"] and row["status"] != "complete"]
    gaps.extend(str(gap)[:300] for gap in shard.get("gaps", ()))
    gaps = sorted(dict.fromkeys(gaps), key=lambda gap: not says_nothing_mapped(gap))
    if state is None:
        state, reason = "partial", "shard publishes no coverage row"
    elif state == "complete" and gaps:
        state, reason = "partial", gaps[0]
    else:
        reason = gaps[0] if gaps and state != "complete" else None
    return {"state": state, "reason": reason, "gaps": gaps[:10], "gap_count": len(gaps),
            "truncation_count": truncation_count(gaps),
            "areas": {name: sum(1 for row in rows if row["status"] == name) for name in _STATE_ORDER}}


def _producer(handoff: AcceptedHandoff | None) -> dict[str, Any]:
    if handoff is None:
        return {"attempt_id": None, "handoff_sha256": None}
    value = handoff.handoff
    return {
        "attempt_id": value.get("attempt_id"),
        "handoff_sha256": handoff.sha256,
        "completion_status": value.get("completion_status"),
        "job_config_sha256": value.get("job_config_sha256"),
    }


@dataclass(slots=True)
class InventoryInputs:
    run_root: Path
    run_id: str
    target_snapshot: str
    job_steps: Mapping[str, Sequence[str]]
    declarations: Mapping[str, Sequence[Any]] = ()  # type: ignore[assignment]
    consumes: Mapping[str, Sequence[str]] = ()  # type: ignore[assignment]
    handoffs: Mapping[str, AcceptedHandoff | None] = ()  # type: ignore[assignment]
    unit_statuses: Mapping[str, Mapping[str, str]] = ()  # type: ignore[assignment]
    shards: Sequence[Mapping[str, Any]] = ()
    restored_shards: Sequence[Mapping[str, Any]] = ()
    shard_conflicts: Sequence[str] = ()
    artifacts: Mapping[str, Sequence[Artifact]] | None = None
    file_job_steps: Mapping[str, Sequence[str]] | None = None
    file_declarations: Mapping[str, Sequence[Any]] | None = None
    managed_publications: bool = False


def _owasp_read(run_root: Path, path_or_ref: Path | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(path_or_ref, Path):
        path = path_or_ref
    else:
        path = safe_path(run_root, str(path_or_ref["path"]))
        expected = path_or_ref.get("sha256")
        if expected and file_sha256(path) != expected:
            raise ValueError("accepted OWASP publication bytes changed")
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, Mapping):
        raise ValueError("accepted OWASP publication must be an object")
    return document


def accepted_owasp_publication(run_root: Path, accepted: AcceptedHandoff | None = None) -> dict[str, Any]:
    """Resolve the completed OWASP workbench manifest from immutable ``out/owasp_documents/`` or pointer."""
    from appsec_review.jobs.artifacts import OWASP_DOCUMENTS
    from appsec_review.runtime.artifacts import completed_instances, resolve_artifact_inputs

    resolved = (
        resolve_artifact_inputs(run_root, OWASP_DOCUMENTS)
        if completed_instances(run_root, OWASP_DOCUMENTS.job)
        else []
    )
    for item in resolved:
        if not item.path.is_file() or item.path.suffix != ".json":
            continue
        manifest = _owasp_read(run_root, item.path)
        if manifest.get("schema") != "appsec-review/owasp-index-manifest/1":
            continue
        if manifest.get("run_id") != run_root.name:
            raise ValueError("accepted OWASP publication belongs to another run")
        if manifest.get("assessment_mode", "qualification") not in {"assessment", "qualification"}:
            raise ValueError("accepted OWASP publication has an invalid assessment mode")
        rel = item.path.relative_to(run_root).as_posix()
        sha = file_sha256(item.path)
        return {
            "status": "accepted",
            "manifest_sha256": sha,
            "manifest_path": rel,
            "assessment_mode": manifest.get("assessment_mode", "qualification"),
            "assessment_bounds": manifest.get("assessment_bounds", {}),
            "accepted_upstream_manifest": manifest.get("accepted_upstream_manifest"),
            "shards": list(manifest.get("shards", ())),
        }
    pointer_path = run_root / "data" / "indexes" / "owasp" / "accepted.json"
    if pointer_path.is_file():
        pointer = _owasp_read(run_root, pointer_path)
        if pointer.get("run_id") != run_root.name:
            raise ValueError("accepted OWASP publication belongs to another run")
        manifest_ref = {"path": str(pointer.get("manifest_path", "")), "sha256": pointer.get("manifest_sha256")}
        manifest = _owasp_read(run_root, manifest_ref)
        if (manifest.get("schema") != "appsec-review/owasp-index-manifest/1"
                or manifest.get("run_id") != run_root.name):
            raise ValueError("accepted OWASP publication belongs to another run")
        if manifest.get("assessment_mode", "qualification") not in {"assessment", "qualification"}:
            raise ValueError("accepted OWASP publication has an invalid assessment mode")
        return {
            "status": "accepted",
            "manifest_sha256": str(pointer["manifest_sha256"]),
            "manifest_path": str(pointer["manifest_path"]),
            "assessment_mode": manifest.get("assessment_mode", "qualification"),
            "assessment_bounds": manifest.get("assessment_bounds", {}),
            "accepted_upstream_manifest": manifest.get("accepted_upstream_manifest"),
            "shards": list(manifest.get("shards", ())),
        }
    if accepted is None:
        return {"status": "unavailable", "reason": "the OWASP workbench has no completed index in this run"}
    manifests = {
        ref["path"]: ref
        for ref in accepted.handoff.get("artifacts", ())
        if (str(ref.get("path", "")).startswith("data/indexes/owasp/manifests/")
            or "owasp_workbench_manifest" in str(ref.get("path", "")))
        and str(ref.get("path", "")).endswith(".json")
    }
    if not manifests:
        return {"status": "unavailable", "reason": "the completed OWASP output carries no workbench manifest"}
    reference = next(iter(manifests.values()))
    manifest = _owasp_read(run_root, reference)
    if (manifest.get("schema") != "appsec-review/owasp-index-manifest/1"
            or manifest.get("run_id") != run_root.name):
        raise ValueError("accepted OWASP publication belongs to another run")
    return {
        "status": "accepted",
        "manifest_sha256": reference["sha256"],
        "manifest_path": reference["path"],
        "assessment_mode": manifest.get("assessment_mode", "qualification"),
        "assessment_bounds": manifest.get("assessment_bounds", {}),
        "accepted_upstream_manifest": manifest.get("accepted_upstream_manifest"),
        "shards": list(manifest.get("shards", ())),
    }


def _owasp_shards(inputs: InventoryInputs) -> tuple[list[Mapping[str, Any]], str | None]:
    accepted = dict(inputs.handoffs).get("job_owasp_control_assessment") if inputs.handoffs else None
    publication = accepted_owasp_publication(inputs.run_root, accepted)
    if publication["status"] != "accepted":
        return [], None
    seen, shards = set(), []
    for member in publication["shards"]:
        if not isinstance(member, Mapping) or not isinstance(member.get("path"), str):
            raise ValueError("OWASP member is invalid")
        document = _owasp_read(inputs.run_root, member)
        identity = (member.get("family"), member.get("shard_id"))
        if identity in seen:
            raise ValueError("OWASP publication contains duplicate members")
        seen.add(identity)
        if (document.get("schema") != "appsec-review/owasp-index-shard/1"
                or any(document.get(key) != member.get(key) for key in ("schema", "family", "shard_id", "fingerprint"))):
            raise ValueError("OWASP member identity differs from its manifest")
        records, gaps = document.get("records"), document.get("gaps")
        if (not isinstance(records, list) or any(not isinstance(record, Mapping) for record in records)
                or type(member.get("record_count")) is not int or member["record_count"] != len(records)
                or document.get("records_sha256") != hashlib.sha256(canonical_json(records)).hexdigest()
                or not isinstance(gaps, list) or any(not isinstance(gap, str) for gap in gaps)
                or gaps != member.get("gaps")):
            raise ValueError("OWASP member records, counts or gaps differ from the publication")
        shards.append({**member, "record_count": len(records), "gaps": list(gaps)})
    return shards, publication["manifest_sha256"]


def _resolve_job_artifacts(inputs: InventoryInputs) -> dict[str, tuple[Artifact, ...]]:
    if inputs.artifacts is not None:
        return {job_id: tuple(items) for job_id, items in inputs.artifacts.items()}
    from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB

    return {
        job_id: ARTIFACTS_BY_JOB[job_id]
        for job_id in inputs.job_steps
        if job_id in ARTIFACTS_BY_JOB
    }


def build_inventory(inputs: InventoryInputs) -> dict[str, Any]:
    """Return inventory rows plus audit violations, warnings and repairs for one run."""
    with validation_scope(inputs.run_root):
        return _build_inventory(inputs)


def _build_inventory(inputs: InventoryInputs) -> dict[str, Any]:
    run_root = inputs.run_root
    violations: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []

    def violate(code: str, job_id: str, subject: str, detail: str) -> None:
        violations.append({"code": code, "job_id": job_id, "subject": subject[:512], "detail": detail[:1024]})

    def warn(code: str, job_id: str, subject: str, detail: str) -> None:
        warnings.append({"code": code, "job_id": job_id, "subject": subject[:512], "detail": detail[:1024]})

    handoffs = dict(inputs.handoffs) if inputs.handoffs else {}
    consumes = dict(inputs.consumes) if inputs.consumes else {}
    unit_statuses = dict(inputs.unit_statuses) if inputs.unit_statuses else {}
    job_artifacts = _resolve_job_artifacts(inputs)

    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def add_row(
        *,
        job_id: str,
        step: str,
        output_kind: str,
        scope: str,
        family: str,
        description: str,
        dataset_schema: str,
        disposition: str,
        declared_disposition: str | None = None,
        store: str = "artifact",
        query_route: Any = None,
        exception_reason: str | None = None,
        sensitivity: str = "internal",
        **values: Any,
    ) -> dict[str, Any]:
        identity = dataset_id(inputs.run_id, job_id, step, scope, output_kind)
        if identity in seen_ids:
            violate("duplicate_dataset_id", job_id, output_kind, f"duplicate scope {scope}")
        seen_ids.add(identity)
        row = {
            "schema": ROW_SCHEMA,
            "dataset_id": identity,
            "run_id": inputs.run_id,
            "job_id": job_id,
            "step": step,
            "output_kind": output_kind,
            "scope": scope,
            "family": family,
            "description": description,
            "dataset_schema": dataset_schema,
            "target_snapshot": inputs.target_snapshot,
            "sensitivity": sensitivity,
            "declared_disposition": declared_disposition or disposition,
            "disposition": disposition,
            "query_route": query_route or {"tool": "artifact_input", "job": job_id, "artifact": output_kind},
            "exception_reason": exception_reason,
            "store": store,
            "producer": {"job": job_id, **_producer(handoffs.get(job_id))},
            "index": None,
            "artifacts": None,
            "record_count": None,
            "relation_count": None,
            **values,
        }
        rows.append(row)
        return row

    known_jobs = set(inputs.job_steps)
    for shard in sorted(inputs.shards, key=shard_key):
        name, shard_id = shard_key(shard)
        job_id = str(shard.get("producer", {}).get("job") or "")
        if job_id not in known_jobs:
            violate("shard_without_registered_producer", job_id or RUNTIME, f"{name}/{shard_id}",
                    "accepted shard does not name a registered, configured producer job")
            continue
        summary = shard_summary(run_root, shard)
        if not summary["counts_agree"]:
            violate("shard_counts_disagree", job_id, f"{name}/{shard_id}",
                    "entity or relation counts differ from the shard's recorded kind counts")
        coverage = _shard_coverage(summary, shard)
        producer = shard.get("producer", {})
        add_row(
            job_id=job_id,
            step="index",
            output_kind=f"index_{name}",
            scope=shard_id,
            family=name,
            description=f"Published retrieval index shard {name}/{shard_id}",
            dataset_schema=str(shard.get("schema") or "appsec-review/retrieval-index/2"),
            disposition="unavailable" if coverage["state"] == "unavailable" else "indexed",
            declared_disposition="indexed",
            store="retrieval",
            query_route={"tool": "search_entities", "index": name},
            index={
                "name": name,
                "shard_id": shard_id,
                "sha256": shard["sha256"],
                "fingerprint": shard["fingerprint"],
                "schema": shard["schema"],
                "entity_kinds": summary["entity_kinds"],
                "relation_kinds": summary["relation_kinds"],
            },
            record_count=summary["entity_count"],
            relation_count=summary["relation_count"],
            language=producer.get("language"),
            build_unit=producer.get("scope_id"),
            query_set=producer.get("query_set"),
            coverage=coverage,
        )

    try:
        owasp_shards, owasp_manifest = _owasp_shards(inputs)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        violate("invalid_owasp_publication", "job_owasp_control_assessment", "owasp",
                f"OWASP workbench could not be verified: {exc}")
        owasp_shards, owasp_manifest = [], None
    if owasp_shards and "job_owasp_control_assessment" in known_jobs:
        by_family: dict[str, list[Mapping[str, Any]]] = {}
        for shard in owasp_shards:
            by_family.setdefault(str(shard.get("family")), []).append(shard)
        for family, members in sorted(by_family.items()):
            gaps = [str(gap)[:300] for shard in members for gap in shard.get("gaps", ())]
            add_row(
                job_id="job_owasp_control_assessment",
                step="owasp",
                output_kind="owasp_workbench",
                scope=family,
                family="owasp_controls",
                description=f"OWASP control assessment shard family {family}",
                dataset_schema="appsec-review/owasp-index-shard/1",
                disposition="indexed",
                declared_disposition="indexed",
                store="owasp",
                query_route={"tool": "owasp_query", "family": family},
                index={
                    "name": f"owasp/{family}",
                    "shard_id": family,
                    "manifest_sha256": owasp_manifest,
                    "sha256": digest(sorted(str(item.get("sha256")) for item in members)),
                    "shard_count": len(members),
                },
                record_count=sum(int(item.get("record_count", 0)) for item in members),
                coverage={"state": "partial" if gaps else "complete", "reason": gaps[0] if gaps else None,
                          "gaps": gaps[:10], "gap_count": len(gaps), "truncation_count": 0},
            )

    from appsec_review.runtime.artifacts import completed_instances, resolve_artifact_inputs

    file_ownership: list[dict[str, Any]] = []
    total_files = 0
    for job_id, artifacts in sorted(job_artifacts.items()):
        instances = completed_instances(run_root, job_id)
        job_ran = bool(instances) or (handoffs.get(job_id) is not None)
        for artifact in artifacts:
            resolved = resolve_artifact_inputs(run_root, artifact) if instances else []
            if resolved:
                file_count = len(resolved)
                size_bytes = sum(
                    item.path.stat().st_size for item in resolved if item.path.is_file()
                )
                total_files += file_count
                sample_refs = [
                    {"instance": item.instance, "reference": item.path.relative_to(run_root).as_posix()}
                    for item in resolved[:5]
                ]
                add_row(
                    job_id=job_id,
                    step="publish",
                    output_kind=artifact.name,
                    scope="run",
                    family=artifact.kind,
                    description=artifact.description or f"{job_id}.{artifact.name}",
                    dataset_schema=f"artifact/{artifact.kind}",
                    disposition="artifact_only",
                    declared_disposition="artifact_only",
                    exception_reason="direct Python Artifact directory output",
                    artifacts={
                        "file_count": file_count,
                        "size_bytes": size_bytes,
                        "instance_count": len({item.instance for item in resolved}),
                        "references": sample_refs,
                    },
                    coverage={"state": "complete", "reason": None, "gaps": [], "gap_count": 0, "truncation_count": 0},
                )
                file_ownership.append({
                    "job_id": job_id,
                    "step": "publish",
                    "output_kind": artifact.name,
                    "accounting_only": True,
                    "in_publication_stage": True,
                    "file_count": file_count,
                    "size_bytes": size_bytes,
                    "sample_paths": [ref["reference"] for ref in sample_refs],
                })
            else:
                statuses = list(unit_statuses.get(job_id, {}).values())
                status_class, reason = _status_class(job_ran, statuses)
                if not artifact.optional and job_ran and status_class == "not_emitted":
                    violate("missing_required_output", job_id, artifact.name,
                            "required Artifact was not emitted by a completed job")
                add_row(
                    job_id=job_id,
                    step="publish",
                    output_kind=artifact.name,
                    scope="run",
                    family=artifact.kind,
                    description=artifact.description or f"{job_id}.{artifact.name}",
                    dataset_schema=f"artifact/{artifact.kind}",
                    disposition="unavailable",
                    declared_disposition="artifact_only",
                    exception_reason="direct Python Artifact directory output",
                    coverage={"state": "unavailable", "reason": reason, "status_class": status_class,
                              "gaps": [reason], "gap_count": 1, "truncation_count": 0},
                )

    for conflict in inputs.shard_conflicts:
        violate("shard_conflict", RUNTIME, conflict, "two producers published different content for one shard")

    for job_id, upstream in sorted(consumes.items()):
        if handoffs.get(job_id) is None and not completed_instances(run_root, job_id):
            continue
        for consumed in upstream:
            if consumed in known_jobs and handoffs.get(consumed) is None and not completed_instances(run_root, consumed):
                warn("upstream_not_run", job_id, consumed, "a consumed upstream job has no completed output")

    repairs = [
        {
            "code": "restored_dropped_shard",
            "job_id": str(shard.get("producer", {}).get("job")),
            "subject": "/".join(shard_key(shard)),
            "detail": "shard was published by its producer but absent from the previously accepted set",
        }
        for shard in sorted(inputs.restored_shards, key=shard_key)
    ]
    rows.sort(key=lambda row: (row["job_id"], row["step"], row["output_kind"], row["scope"]))
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["disposition"]] = counts.get(row["disposition"], 0) + 1
    return {
        "schema": INVENTORY_SCHEMA,
        "run_id": inputs.run_id,
        "target_snapshot": inputs.target_snapshot,
        "rows": rows,
        "disposition_counts": dict(sorted(counts.items())),
        "file_ownership": file_ownership,
        "run_tree": {
            "file_count": total_files,
            "truncated": False,
            "audit_scope": "immutable_artifact_directories",
            "scratch_audited": False,
            "scan_errors": [],
            "unaccounted_count": 0,
            "unreferenced_index_files": 0,
        },
        "audit": {
            "schema": AUDIT_SCHEMA,
            "status": "FAILED" if violations else "PASSED",
            "violations": violations,
            "warnings": warnings,
            "repairs": repairs,
        },
    }
