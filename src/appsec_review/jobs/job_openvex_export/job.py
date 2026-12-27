"""Model-free affected-only projection, with reproof immediately before runtime acceptance."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import time
from typing import Any, Callable, Mapping

from appsec_review.jobs.accepted_review import AUDIT_SOURCE_ARTIFACTS, dedup_artifacts
from appsec_review.jobs.artifacts import (
    ATTACK_CHAINS,
    CLAIM_LEDGER,
    DEPENDENCY_HANDOFF,
    INFERENCE_REVIEW_PACKAGES,
    LEAD_TRIAGE,
    OPENVEX_DEPENDENCY_ACCOUNTING,
    OPENVEX_DEPENDENCY_DOCUMENTS,
    OPENVEX_DOCUMENTS,
    OPENVEX_EXPORT_ACCOUNTING,
    OPENVEX_VERIFIED_INPUTS,
    LIBRARY_REACHABILITY_SUMMARY,
    LIBRARY_VULNERABILITIES,
    PUBLICATION_GATE_DECISIONS,
    REVIEW_ACCEPTED_SCOPE,
    REVIEW_AUDIT_CONTINUATIONS,
    REVIEW_AUDIT_METADATA,
    REVIEW_CELLS,
    REVIEW_DECISION_AUDIT,
    REVIEW_DECISION_BASES,
    REVIEW_DECISIONS,
    REVIEW_INTAKE,
    REVIEW_VERIFICATION_COVERAGE,
    SCA_REACHABILITY,
    SCORES_AND_FINDINGS,
    TARGET_ACQUISITION,
)
from appsec_review.observability.spans import operation_span
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.contracts import DispatchClass, TargetAccess

from .contracts import (
    ArtifactRef, DOCUMENT_NAME, ExportError, ExportFailureReason as Reason, ExportPhase,
    JOB_ID, MAX_RESULT_BYTES, OPENVEX_EXPORT_HANDOFF_SCHEMA, SCHEMA_SHA256,
    SizedArtifactRef, UPSTREAM_LICENSE_SHA256, UPSTREAM_LOCK_SHA256, VERIFIED_INPUTS_NAME,
    VerifiedInputs, canonical_bytes, json_body, normalize_timestamp, parse_json_bytes,
)
from . import dependencies
from .inputs import BoundedInputReader, deadline_scope, reprove_inputs, verify_inputs
from .projection import assemble_export
from .reporting import read_output, upstream_inputs
from .settings import OpenVexExportSettings
from .validation import schema_registry, schema_resource_root, schema_validator, validate_export

TOPOLOGY = {"load": ("verify_inputs",), "export": ("assemble",), "acceptance": ("publish_handoff",)}
_SCHEMA_DIRECTORY = "steps/load/tasks/verify_inputs/schemas/openvex-export"

PRODUCES: tuple[Artifact, ...] = (
    OPENVEX_DEPENDENCY_DOCUMENTS,
    OPENVEX_DEPENDENCY_ACCOUNTING,
    OPENVEX_VERIFIED_INPUTS,
    OPENVEX_DOCUMENTS,
    OPENVEX_EXPORT_ACCOUNTING,
)

CONSUMES: tuple[Artifact, ...] = dedup_artifacts(
    TARGET_ACQUISITION,
    REVIEW_INTAKE,
    DEPENDENCY_HANDOFF,
    SCA_REACHABILITY,
    LIBRARY_REACHABILITY_SUMMARY,
    LIBRARY_VULNERABILITIES,
    PUBLICATION_GATE_DECISIONS,
    REVIEW_ACCEPTED_SCOPE,
    LEAD_TRIAGE,
    INFERENCE_REVIEW_PACKAGES,
    REVIEW_CELLS,
    CLAIM_LEDGER,
    ATTACK_CHAINS,
    SCORES_AND_FINDINGS,
    REVIEW_AUDIT_METADATA,
    REVIEW_DECISION_AUDIT,
    REVIEW_DECISIONS,
    REVIEW_VERIFICATION_COVERAGE,
    REVIEW_DECISION_BASES,
    REVIEW_AUDIT_CONTINUATIONS,
    *AUDIT_SOURCE_ARTIFACTS,
)


def _settings(unit: UnitContext) -> OpenVexExportSettings:
    settings = OpenVexExportSettings.from_frozen_mapping(unit.job.config.settings)
    settings.require_enabled()
    return settings


def _release(unit: UnitContext) -> str:
    releases = unit.job.review_policy.releases.values
    return releases.get(JOB_ID, releases.get("platform", "undeclared"))


def _validate(context: Any, _result: Any) -> None:
    settings = OpenVexExportSettings.from_frozen_mapping(context.config.settings)
    settings.require_enabled()
    if tuple(context.config.steps) != tuple(TOPOLOGY) or any(
            tuple(context.config.step(step).tasks) != tasks for step, tasks in TOPOLOGY.items()):
        raise ValueError("OpenVEX task topology does not match central configuration")


def _write(unit: UnitContext, path: Path, payload: bytes) -> SizedArtifactRef:
    root = unit.job.run_root.resolve()
    relative = path.absolute().relative_to(root).as_posix()
    reference = SizedArtifactRef(relative, hashlib.sha256(payload).hexdigest(), len(payload))
    reader = BoundedInputReader(root, _settings(unit), phase=ExportPhase.ACCEPT)
    try:
        reader.path(relative)
    except ExportError as exc:
        if exc.reason != Reason.INPUT_MISSING:
            raise
    else:
        if read_output(root, reference, _settings(unit), max_bytes=len(payload)) != payload:
            raise ExportError("immutable output conflicts with existing bytes", reason=Reason.IDENTITY_CONFLICT,
                              phase=ExportPhase.ACCEPT)
        path.chmod(0o600)
        return reference
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    reader.path(path.parent.relative_to(root).as_posix())
    path.parent.chmod(0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o600)
    read_output(root, reference, _settings(unit), max_bytes=len(payload))
    return reference


def _stage_unit_json(unit: UnitContext, name: str, document: Mapping[str, Any]) -> dict[str, str]:
    from uuid import uuid4

    settings = _settings(unit)
    root = unit.job.run_root.resolve()
    target = (unit.unit_root / name).absolute()
    relative = Path(os.path.normpath(target)).relative_to(root).as_posix()
    payload = canonical_bytes(document)
    reference = SizedArtifactRef(relative, hashlib.sha256(payload).hexdigest(), len(payload))
    reader = BoundedInputReader(root, settings, phase=ExportPhase.LOAD)
    try:
        reader.path(relative)
    except ExportError as exc:
        if exc.reason != Reason.INPUT_MISSING:
            raise
    else:
        if read_output(root, reference, settings, max_bytes=len(payload)) != payload:
            raise ExportError("immutable output conflicts with existing bytes", reason=Reason.IDENTITY_CONFLICT,
                              phase=ExportPhase.LOAD)
        target.chmod(0o600)
        return reference.reference.to_json()
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    reader.path(target.parent.relative_to(root).as_posix())
    target.parent.chmod(0o700)
    tmp_path = target.parent / f".tmp-{uuid4().hex}.json"
    descriptor = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        tmp_path.chmod(0o600)
        os.replace(tmp_path, target)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    read_output(root, reference, settings, max_bytes=len(payload))
    return reference.reference.to_json()


def build_job(*, repository_root: Path | None = None) -> Job:
    def repo(unit: UnitContext) -> Path:
        return Path(repository_root or unit.job.repository_root)

    def schemas(unit: UnitContext, verified: VerifiedInputs, *, create: bool) -> VerifiedInputs:
        settings = _settings(unit)
        schema_registry(repository_root=repo(unit))
        source = schema_resource_root(repo(unit))
        prefix = unit.job.attempt_root / _SCHEMA_DIRECTORY
        references = []
        for relative, expected in {
            **SCHEMA_SHA256, "upstream/upstream.lock.json": UPSTREAM_LOCK_SHA256,
            "upstream/LICENSE": UPSTREAM_LICENSE_SHA256,
        }.items():
            payload = (source / relative).read_bytes()
            if hashlib.sha256(payload).hexdigest() != expected:
                raise ExportError("offline schema bytes changed", reason=Reason.INPUT_TAMPERED, phase=ExportPhase.LOAD)
            path = (prefix / relative).absolute()
            name = Path(os.path.normpath(path)).relative_to(unit.job.run_root.resolve()).as_posix()
            reference = SizedArtifactRef(name, expected, len(payload))
            if create:
                _write(unit, unit.job.run_root / name, payload)
            else:
                read_output(unit.job.run_root, reference, settings, max_bytes=len(payload))
            references.append(reference)
        measured = BoundedInputReader(unit.job.run_root, settings, phase=ExportPhase.ACCEPT,
                                      seed_inventory=verified.input_inventory)
        for reference in references:
            measured.verify(reference)
        measured.reprove(skip_seeded=True)
        return replace(verified, input_inventory=measured.inventory)

    def loaded(unit: UnitContext) -> VerifiedInputs:
        reference = ArtifactRef.from_mapping(unit.output("load.verify_inputs")["artifact"])
        payload = read_output(unit.job.run_root, reference, _settings(unit),
                              max_bytes=_settings(unit).max_manifest_bytes)
        return VerifiedInputs.from_mapping(parse_json_bytes(payload, max_bytes=_settings(unit).max_manifest_bytes))

    def reprove(unit: UnitContext, verified: VerifiedInputs) -> None:
        reprove_inputs(
            unit.job.run_root, upstream_inputs(verified), _settings(unit), repo(unit),
            resolved_config_sha256=unit.job.resolved_config_sha256,
        )
        current = schemas(unit, upstream_inputs(verified), create=False)
        if canonical_bytes(current.to_json()) != canonical_bytes(verified.to_json()):
            raise ExportError("verified inputs changed before acceptance", reason=Reason.INPUT_STALE,
                              phase=ExportPhase.ACCEPT)

    def load(unit: UnitContext) -> Mapping[str, Any]:
        unit.job.events.write("OPENVEX_EXPORT_STARTED", invocation_id=unit.job.attempt_id)
        verified = schemas(
            unit,
            verify_inputs(
                unit.job.run_root, _settings(unit), repo(unit),
                resolved_config_sha256=unit.job.resolved_config_sha256,
            ),
            create=True,
        )
        verified_out = unit.job.output_dir(OPENVEX_VERIFIED_INPUTS) / VERIFIED_INPUTS_NAME
        reference = _write(unit, verified_out, canonical_bytes(verified.to_json()))
        dependency_result, dependency_payload = dependencies.dependency_projection(
            unit.job.run_root, verified, _settings(unit), repo(unit), _release(unit),
            already_reproved=True)
        staged_dependency = _stage_unit_json(
            unit,
            "dependency-projection.json",
            {
                "result": dependency_result,
                "document_utf8": None if dependency_payload is None else dependency_payload.decode("utf-8"),
            },
        )
        unit.job.events.write("OPENVEX_INPUTS_VERIFIED", invocation_id=unit.job.attempt_id,
                              package_count=len(verified.findings), binding_count=len(verified.input_inventory),
                              input_bytes=verified.total_input_bytes,
                              resolved_config_sha256=verified.provenance.resolved_config_sha256,
                              gate_handoff_sha256=verified.provenance.gate_handoff.sha256)
        return {"artifact": reference.reference.to_json(),
                "dependency_source": None if dependency_result is None else dependency_result["source"],
                "dependency_projection": staged_dependency,
                "schema_artifacts": [ref.to_json() for ref in verified.input_inventory
                                     if "/steps/load/tasks/verify_inputs/schemas/" in ref.path],
                "gaps": [], "terminal_status": "SUCCEEDED"}

    def assemble(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        verified = loaded(unit)
        check_reader = BoundedInputReader(
            unit.job.run_root, settings, phase=ExportPhase.ASSEMBLE,
            seed_inventory=verified.input_inventory,
        )
        check_reader.reprove(skip_seeded=False)
        output_prefix = unit.job.output_dir(OPENVEX_DOCUMENTS).relative_to(unit.job.run_root).as_posix()
        bundle = assemble_export(verified, settings, _release(unit), output_prefix=output_prefix)
        with operation_span(unit.job.events, "openvex.validate", unit_id=unit.unit_id):
            validate_export(bundle, verified, settings)
        for reference, payload in ((bundle.document_ref, bundle.document_bytes),
                                   (bundle.manifest_ref, bundle.manifest_bytes), (bundle.result_ref, bundle.result_bytes)):
            if reference is not None:
                assert payload is not None
                _write(unit, unit.job.run_root / reference.path, payload)
        dependency = dependency_files(unit, verified, create=True)
        unit.job.events.write("OPENVEX_EXPORT_ACCOUNTED", invocation_id=unit.job.attempt_id,
                              **json_body(bundle.manifest["accounting"]))
        return {"artifact": bundle.result_ref.reference.to_json(),
                "manifest": bundle.manifest_ref.reference.to_json(),
                "document": None if bundle.document_ref is None else bundle.document_ref.reference.to_json(),
                "dependencies": dependency,
                "gaps": [], "terminal_status": "SUCCEEDED"}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        settings, verified = _settings(unit), loaded(unit)
        reprove(unit, verified)
        dependency = dependency_files(unit, verified, create=False)
        if unit.output("export.assemble").get("dependencies") != dependency:
            raise ExportError("dependency export identity changed", reason=Reason.IDENTITY_CONFLICT,
                              phase=ExportPhase.ACCEPT)
        prefix = unit.job.output_dir(OPENVEX_DOCUMENTS).relative_to(unit.job.run_root).as_posix()
        expected = assemble_export(verified, settings, _release(unit), output_prefix=prefix)
        validate_export(expected, verified, settings)
        if unit.output("export.assemble")["artifact"] != expected.result_ref.reference.to_json():
            raise ExportError("assembled result identity changed", reason=Reason.IDENTITY_CONFLICT,
                              phase=ExportPhase.ACCEPT)
        for reference, payload, bound in (
            (expected.document_ref, expected.document_bytes, settings.max_document_bytes),
            (expected.manifest_ref, expected.manifest_bytes, settings.max_manifest_bytes),
            (expected.result_ref, expected.result_bytes, MAX_RESULT_BYTES),
        ):
            if reference is not None and read_output(
                    unit.job.run_root, reference, settings, max_bytes=bound) != payload:
                raise ExportError("export bytes do not match canonical reassembly", reason=Reason.INPUT_TAMPERED,
                                  phase=ExportPhase.ACCEPT)
        if expected.document_ref is None:
            absent = unit.job.run_root / prefix / DOCUMENT_NAME
            if absent.exists() or absent.is_symlink():
                raise ExportError("empty export has an unexpected document", reason=Reason.IDENTITY_CONFLICT,
                                  phase=ExportPhase.ACCEPT)
        result = expected.result
        return {"schema": OPENVEX_EXPORT_HANDOFF_SCHEMA, "artifact": expected.result_ref.reference.to_json(),
                "dependencies": dependency,
                "item_count": result["statement_count"],
                "gaps": list(result["gaps"]) + (dependency["gaps"] if dependency else []),
                "terminal_status": "COMPLETED_WITH_GAPS" if result["gaps"] or dependency and dependency["gaps"]
                else "SUCCEEDED"}

    def dependency_files(unit: UnitContext, verified: VerifiedInputs, *, create: bool) -> dict[str, Any] | None:
        settings = _settings(unit)
        load_output = unit.output("load.verify_inputs")
        if create and isinstance(load_output.get("dependency_projection"), Mapping):
            proj_ref = ArtifactRef.from_mapping(load_output["dependency_projection"])
            max_cached = settings.max_document_bytes + MAX_RESULT_BYTES
            staged = parse_json_bytes(
                read_output(unit.job.run_root, proj_ref, settings, max_bytes=max_cached),
                max_bytes=max_cached,
            )
            raw_res = staged.get("result")
            result = None if raw_res is None else dict(raw_res)
            raw_doc = staged.get("document_utf8")
            payload = None if raw_doc is None else str(raw_doc).encode("utf-8")
        else:
            result, payload = dependencies.dependency_projection(
                unit.job.run_root, verified, settings, repo(unit), _release(unit),
                already_reproved=True)
        source = None if result is None else result["source"]
        if source != unit.output("load.verify_inputs").get("dependency_source"):
            raise ExportError("admitted dependency input changed", reason=Reason.INPUT_STALE, phase=ExportPhase.ACCEPT)
        if result is None:
            return None
        doc_dir = unit.job.output_dir(OPENVEX_DEPENDENCY_DOCUMENTS)
        acc_dir = unit.job.output_dir(OPENVEX_DEPENDENCY_ACCOUNTING)

        def persist(directory: Path, name: str, data: bytes, *, max_bytes: int) -> dict[str, str]:
            if len(data) > max_bytes:
                raise ExportError("dependency export artifact exceeds its byte bound",
                                  reason=Reason.BOUND_EXCEEDED,
                                  phase=ExportPhase.ASSEMBLE if create else ExportPhase.ACCEPT)
            path = directory / name
            ref = ArtifactRef(path.relative_to(unit.job.run_root).as_posix(), hashlib.sha256(data).hexdigest())
            if create:
                _write(unit, path, data)
            elif read_output(unit.job.run_root, ref, settings, max_bytes=max_bytes) != data:
                raise ExportError("dependency export bytes changed", reason=Reason.INPUT_TAMPERED, phase=ExportPhase.ACCEPT)
            return ref.to_json()

        document_ref = None if payload is None else persist(
            doc_dir, dependencies.DOCUMENT_NAME, payload, max_bytes=settings.max_document_bytes)
        result["document"] = document_ref
        schema_validator("openvex-dependencies.schema.json", repository_root=repo(unit)).validate(result)
        result_ref = persist(acc_dir, dependencies.RESULT_NAME, canonical_bytes(result), max_bytes=MAX_RESULT_BYTES)
        return {"artifact": result_ref, "document": document_ref, "gaps": result["gaps"],
                "statements_by_status": result["statements_by_status"]}

    def measured(handler: Callable[[UnitContext], Mapping[str, Any]], phase: ExportPhase,
                 operation: str) -> Callable[[UnitContext], Mapping[str, Any]]:
        def execute(unit: UnitContext) -> Mapping[str, Any]:
            try:
                settings = _settings(unit)
                reader = BoundedInputReader(unit.job.run_root, settings, phase=phase)
                claim_path = (unit.job.attempt_root / "claim.json").relative_to(unit.job.run_root).as_posix()
                claim = reader.json(reader.pin(claim_path).reference)
                started = datetime.fromisoformat(normalize_timestamp(claim["started_at"]).replace("Z", "+00:00"))
                elapsed = (datetime.now(timezone.utc) - started).total_seconds()
                if elapsed < 0 or elapsed >= settings.timeout_seconds:
                    raise ExportError("OpenVEX attempt deadline exceeded", reason=Reason.TIMED_OUT, phase=phase)
                remaining = settings.timeout_seconds - elapsed
                deadline = time.monotonic() + remaining
                with deadline_scope(remaining), operation_span(unit.job.events, operation, unit_id=unit.unit_id):
                    result = handler(unit)
                    document = None
                    if phase == ExportPhase.ACCEPT:
                        reference = ArtifactRef.from_mapping(result["artifact"])
                        document = parse_json_bytes(read_output(
                            unit.job.run_root, reference, settings, max_bytes=MAX_RESULT_BYTES),
                            max_bytes=MAX_RESULT_BYTES)
                    if time.monotonic() >= deadline:
                        raise ExportError("OpenVEX attempt deadline exceeded", reason=Reason.TIMED_OUT, phase=phase)
                    if document is not None:
                        unit.job.events.write(
                            "OPENVEX_EXPORT_COMPLETED", invocation_id=unit.job.attempt_id,
                            outcome=document["outcome"], result_reference=reference.to_json(),
                            document_present=document["document"] is not None,
                            document_bytes=0 if document["document"] is None else document["document"]["size_bytes"],
                            **dependencies.telemetry(result.get("dependencies")))
                    return result
            except Exception as exc:
                reason = (exc.reason if isinstance(exc, ExportError) else Reason.IO_ERROR if isinstance(exc, OSError)
                          else Reason.SEMANTIC_INVALID if isinstance(exc, ValueError) else Reason.INTERNAL_ERROR)
                unit.job.events.write("OPENVEX_EXPORT_FAILED", invocation_id=unit.job.attempt_id,
                                      phase=(exc.phase if isinstance(exc, ExportError) else phase).value,
                                      reason=reason.value)
                raise
        return execute

    units = (
        Unit("load.verify_inputs", measured(load, ExportPhase.LOAD, "openvex.verify_inputs")),
        Unit("export.assemble", measured(assemble, ExportPhase.ASSEMBLE, "openvex.assemble"), ("load.verify_inputs",)),
        Unit("acceptance.publish_handoff", measured(publish, ExportPhase.ACCEPT, "openvex.accept"),
             ("load.verify_inputs", "export.assemble")),
    )
    return Job(
        JOB_ID,
        "openvex_export",
        UnitExecutor(units).execute,
        input_validators=(_validate,),
        schema_identity=OPENVEX_EXPORT_HANDOFF_SCHEMA,
        units=units,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=("job_final_publication_gate",),
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        propagate_handoff=True,
    )
