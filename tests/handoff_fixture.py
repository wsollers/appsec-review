"""Publish structurally complete synthetic job outputs into the immutable directory layout."""
from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
from pathlib import Path
import shutil
from typing import Any

from appsec_review.interchange import (
    ArtifactReference,
    CoverageDisposition,
    CoverageSummary,
    HANDOFF_SCHEMA,
    OUTCOMES_SCHEMA,
    UnitOutcome,
    classify_producer_status,
    decode_handoff,
    handoff_input_projection,
    input_set_sha256,
)
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
from appsec_review.retrieval.index import MANIFEST_SCHEMA
from appsec_review.runtime.artifacts import (
    ATTEMPT_DIR_RE,
    Artifact,
    GapStreamWriter,
    flip_current_symlink,
    next_attempt_dir,
    resolve_current_attempt,
    unit_step_dir,
    unseal_tree,
    validate_instance_name,
    write_instance_status,
)
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256


def frozen_job_config_sha256(document: Mapping[str, Any], job_id: str) -> str:
    """Hash the frozen job table from a resolved configuration document."""
    jobs = document.get("jobs", {})
    job_table = jobs.get(job_id, {}) if isinstance(jobs, Mapping) else {}
    return hashlib.sha256(canonical_json(job_table)).hexdigest()


def _normalize_configuration_manifest(run_root: Path) -> None:
    from appsec_review.runtime.configuration import CONFIGURATION_SCHEMA

    directory = run_root / "data" / "configuration"
    manifest_path = directory / "manifest.json"
    resolved_path = directory / "resolved.json"
    if not manifest_path.is_file() or not resolved_path.is_file():
        return
    source_path = directory / "appsec-review.toml"
    if not source_path.is_file():
        atomic_bytes(source_path, b"# Synthetic unit configuration\n")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != CONFIGURATION_SCHEMA or "source_sha256" not in manifest:
        manifest["schema"] = CONFIGURATION_SCHEMA
        manifest["source_sha256"] = file_sha256(source_path)
        manifest["resolved_sha256"] = file_sha256(resolved_path)
        manifest.setdefault("sources", [])
        atomic_json(manifest_path, manifest)


def _freeze_configuration(run_root: Path, job_id: str) -> tuple[str, str]:
    from appsec_review.config import load_config
    from appsec_review.runtime.configuration import CONFIGURATION_SCHEMA
    from appsec_review.runtime.runner import JobRunner

    directory = run_root / "data" / "configuration"
    resolved_path = directory / "resolved.json"
    if not resolved_path.is_file():
        candidates = [
            parent / "appsec-review.toml"
            for parent in (run_root, run_root.parent, run_root.parent.parent)
        ]
        source = next((path for path in candidates if path.is_file()), None)
        if source is not None:
            JobRunner(load_config(source))._bind_configuration(run_root)
            _normalize_configuration_manifest(run_root)
        else:
            import os
            from appsec_review.config.host_pins import (
                HOST_PINS_ENV,
                HostPins,
                host_pins_path,
                serialize_host_pins,
            )

            repo_root = Path(__file__).parents[1]
            pins_file = host_pins_path(repo_root)
            if pins_file.is_file() or os.environ.get(HOST_PINS_ENV):
                config = load_config(repo_root / "appsec-review.toml")
            else:
                from tests.host_pins_support import fixture_bindings, fixture_preinstalled

                pins = HostPins(
                    pins_file,
                    serialize_host_pins(fixture_bindings(), fixture_preinstalled()),
                )
                config = load_config(repo_root / "appsec-review.toml", host_pins=pins)
            document = json.loads(config.resolved_json)
            document.pop("configuration_host_pins", None)
            for name in (
                "fixture",
                "post",
                "live",
                "job_fixture",
                "branch_a",
                "branch_b",
                "retrieval_producer",
                "specialized_producer",
                "consumer",
                job_id,
            ):
                document["jobs"].setdefault(
                    name, {"name": name, "workers": 1, "settings": {}, "steps": {}}
                )
            atomic_bytes(directory / "appsec-review.toml", config.source_path.read_bytes())
            atomic_bytes(resolved_path, canonical_json(document))
            atomic_json(
                directory / "manifest.json",
                {
                    "schema": CONFIGURATION_SCHEMA,
                    "source_sha256": file_sha256(directory / "appsec-review.toml"),
                    "resolved_sha256": file_sha256(resolved_path),
                    "resolved": {"path": "resolved.json", "sha256": file_sha256(resolved_path)},
                },
            )
    document = json.loads(resolved_path.read_text(encoding="utf-8"))
    return file_sha256(resolved_path), frozen_job_config_sha256(document, job_id)


def write_fixture_configuration_revision(run_root: Path, document: Mapping[str, Any]) -> str:
    """Complete the synthetic baseline before constructing a hash-bound revision."""
    from appsec_review.config.operational import operational_changes
    from appsec_review.runtime.configuration import CONFIGURATION_SCHEMA, REVISION_SCHEMA

    base = run_root / "data/configuration"
    source = base / "appsec-review.toml"
    if not source.exists():
        atomic_bytes(source, b"# Synthetic unit configuration\n")
    manifest_path = base / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes()) if manifest_path.exists() else {}
    manifest.update(
        schema=CONFIGURATION_SCHEMA,
        source_sha256=file_sha256(source),
        resolved_sha256=file_sha256(base / "resolved.json"),
    )
    atomic_json(manifest_path, manifest)
    payload = canonical_json(document)
    identity = hashlib.sha256(payload).hexdigest()
    directory = base / "revisions" / identity
    atomic_bytes(directory / "resolved.json", payload)
    atomic_bytes(directory / "appsec-review.toml", source.read_bytes())
    atomic_json(
        directory / "manifest.json",
        {
            "schema": REVISION_SCHEMA,
            "resolved_sha256": identity,
            "source_sha256": file_sha256(source),
            "base_resolved_sha256": manifest["resolved_sha256"],
            "operational_changes": operational_changes(
                json.loads((base / "resolved.json").read_bytes()), document
            ),
        },
    )
    return identity


def _collect_run_artifacts(run_root: Path, node: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen: set[str] = set()

    def walk(item: Any) -> None:
        if isinstance(item, Mapping):
            raw_path = item.get("path")
            raw_sha = item.get("sha256")
            if (
                isinstance(raw_path, str)
                and isinstance(raw_sha, str)
                and not raw_path.startswith("/")
                and "\\" not in raw_path
                and ":" not in raw_path
                and raw_path.startswith(("data/", "jobs/"))
                and ".." not in raw_path.split("/")
            ):
                candidate = run_root / raw_path
                if candidate.is_file() and raw_path not in seen:
                    seen.add(raw_path)
                    found.append({"path": raw_path, "sha256": raw_sha})
            for child in item.values():
                walk(child)
        elif isinstance(item, (list, tuple)):
            for child in item:
                walk(child)

    walk(node)
    return found


def _select_target_artifacts(
    job_id: str,
    source_path: Path,
    unit_step: str | None,
    doc: Mapping[str, Any] | None,
) -> list[Artifact]:
    job_artifacts = ARTIFACTS_BY_JOB.get(job_id, ())
    if not job_artifacts:
        return []
    doc_schema = str(doc.get("schema") or "") if isinstance(doc, Mapping) else ""
    if doc_schema == MANIFEST_SCHEMA:
        return [art for art in job_artifacts if "manifest" in art.name or "manifest" in art.schema]
    suffix = source_path.suffix.lower()
    if suffix == ".sqlite":
        sqlite_arts = [art for art in job_artifacts if art.kind == "sqlite"]
        parent_hint = source_path.parent.name.lower()
        stem_hint = source_path.stem.lower()
        by_index = [
            art
            for art in sqlite_arts
            if parent_hint in art.indexes
            or any(idx in stem_hint for idx in art.indexes)
            or parent_hint in art.name
            or art.name in stem_hint
        ]
        if by_index:
            return [by_index[0]]
        if unit_step:
            by_step = [art for art in sqlite_arts if art.step == unit_step]
            if by_step:
                return [by_step[0]]
        return sqlite_arts[:1]
    if doc_schema:
        exact_schema = [art for art in job_artifacts if art.kind != "dir" and art.schema == doc_schema]
        if exact_schema:
            return [exact_schema[0]]
        schema_prefix = doc_schema.rsplit("/", 1)[0] + "/"
        family_schema = [
            art for art in job_artifacts if art.kind != "dir" and art.schema.startswith(schema_prefix)
        ]
        if family_schema:
            return [family_schema[0]]
    if suffix == ".jsonl":
        jsonl_arts = [
            art
            for art in job_artifacts
            if art.kind == "jsonl" or "jsonl" in art.pattern or art.pattern.endswith(".json*")
        ]
        if unit_step:
            step_jsonl = [art for art in jsonl_arts if art.step == unit_step]
            if step_jsonl:
                return [step_jsonl[0]]
        if jsonl_arts:
            return [jsonl_arts[0]]
    non_sqlite = [art for art in job_artifacts if art.kind not in {"dir", "sqlite"}]
    if unit_step:
        by_step = [art for art in non_sqlite if art.step == unit_step]
        if by_step:
            json_preferred = [art for art in by_step if art.kind == "json"]
            return [json_preferred[0] if json_preferred else by_step[0]]
    acceptance_arts = [
        art
        for art in non_sqlite
        if art.step in {"acceptance", "publication", "publish", "publish_catalog", "publish_intake", "plan_acceptance"}
    ]
    if acceptance_arts:
        json_preferred = [art for art in acceptance_arts if art.kind == "json"]
        return [json_preferred[0] if json_preferred else acceptance_arts[0]]
    return non_sqlite[:1]


def _copy_into_out_dir(dest_dir: Path, source: Path, rel_hint: str) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = dest_dir / source.name
    if target.exists():
        if file_sha256(target) == file_sha256(source):
            return target
        prefix = Path(rel_hint).parent.name
        alt = f"{prefix}_{source.name}" if prefix else f"{hashlib.sha256(rel_hint.encode()).hexdigest()[:8]}_{source.name}"
        target = dest_dir / alt
    atomic_bytes(target, source.read_bytes())
    return target


def _materialize_attempt_outputs(
    run_root: Path,
    attempt_dir: Path,
    job_id: str,
    outputs: Mapping[str, Any],
    explicit_refs: list[dict[str, Any]],
    parsed_docs: Mapping[str, Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    out_root = attempt_dir / "out"
    out_root.mkdir(parents=True, exist_ok=True)
    job_artifacts = ARTIFACTS_BY_JOB.get(job_id, ())
    dir_artifacts = [art for art in job_artifacts if art.kind == "dir"]
    published_counts: dict[str, dict[str, Any]] = {}

    def record_out(art_name: str, kind: str) -> None:
        entry = published_counts.setdefault(art_name, {"kind": kind, "count": 0})
        entry["count"] = int(entry["count"]) + 1

    unit_for_path: dict[str, str] = {}
    for unit_id, output in outputs.items():
        if not isinstance(output, Mapping):
            continue
        unit_step = unit_id.split(".", 1)[0] if "." in unit_id else unit_id
        for dir_key in ("directory", "package_directory"):
            raw_dir = output.get(dir_key)
            dir_rel = raw_dir.get("path") if isinstance(raw_dir, Mapping) else raw_dir
            if isinstance(dir_rel, str) and not dir_rel.startswith("/") and ".." not in dir_rel.split("/"):
                src_dir = run_root / dir_rel
                if src_dir.is_dir():
                    target_name = dir_artifacts[0].name if dir_artifacts else dir_key
                    dst_dir = out_root / target_name
                    if src_dir.resolve() != dst_dir.resolve():
                        if dst_dir.exists():
                            unseal_tree(dst_dir)
                            shutil.rmtree(dst_dir)
                        shutil.copytree(src_dir, dst_dir)
                    record_out(target_name, "dir")
        for ref in _collect_run_artifacts(run_root, output):
            unit_for_path.setdefault(ref["path"], unit_step)

    all_refs: dict[str, dict[str, Any]] = {ref["path"]: ref for ref in explicit_refs}
    for path_str in unit_for_path:
        src = run_root / path_str
        if src.is_file():
            all_refs.setdefault(
                path_str,
                {"path": path_str, "sha256": file_sha256(src), "size_bytes": src.stat().st_size},
            )

    for rel_path in all_refs:
        source = run_root / rel_path
        if not source.is_file():
            continue
        if attempt_dir.resolve() in source.resolve().parents and "out" in source.relative_to(attempt_dir).parts:
            art_dir_name = source.relative_to(out_root).parts[0]
            record_out(art_dir_name, "file")
            continue
        doc = parsed_docs.get(rel_path)
        selected = _select_target_artifacts(job_id, source, unit_for_path.get(rel_path), doc)
        if isinstance(doc, Mapping) and doc.get("schema") == MANIFEST_SCHEMA:
            target_names = [art.name for art in selected] or ["index_manifest"]
            if job_id == "job_review_data_indexing" and "accepted_index_manifest" not in target_names:
                target_names.append("accepted_index_manifest")
            for name in dict.fromkeys(target_names):
                _copy_into_out_dir(out_root / name, source, rel_path)
                record_out(name, "json")
            continue
        if selected:
            for art in selected:
                _copy_into_out_dir(out_root / art.name, source, rel_path)
                record_out(art.name, art.kind)
        elif not job_artifacts:
            _copy_into_out_dir(out_root / "artifacts", source, rel_path)
            record_out("artifacts", "file")

    return published_counts


def write_fixture_handoff(
    run_root: Path,
    path: Path,
    value: Mapping[str, Any],
    *,
    target_snapshot: str | None = None,
    configuration_sha256: str | None = None,
    instance: str = "default",
) -> Path:
    """Publish a synthetic job output into ``jobs/<job_id>/<instance>/current/`` and ``path``."""
    run_root = Path(run_root)
    path = Path(path)
    relative = path.relative_to(run_root).parts if path.is_relative_to(run_root) else ()
    job_id = value.get("job_id")
    if job_id is None:
        if relative and relative[0] == "jobs" and len(relative) >= 2:
            job_id = relative[1]
        elif "jobs" in relative:
            job_id = relative[relative.index("jobs") + 1]
        else:
            job_id = "fixture"
    job_id = str(job_id)

    if instance == "default" and len(relative) >= 3 and relative[0] == "jobs" and relative[1] == job_id:
        try:
            instance = validate_instance_name(relative[2])
        except ValueError:
            instance = "default"
    else:
        instance = validate_instance_name(instance)

    outputs = dict(value.get("outputs", {}))
    artifacts: dict[str, dict[str, Any]] = {}
    parsed_docs: dict[str, Mapping[str, Any]] = {}
    snapshots: set[str] = set()

    def retain(reference: Mapping[str, Any]) -> ArtifactReference:
        source = run_root / str(reference["path"])
        actual = {
            "path": str(reference["path"]),
            "sha256": file_sha256(source),
            "size_bytes": source.stat().st_size,
        }
        if actual["sha256"] != reference["sha256"]:
            raise ValueError("synthetic handoff artifact changed")
        artifacts[actual["path"]] = actual
        if source.suffix == ".json":
            try:
                document = json.loads(source.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                document = None
            if isinstance(document, dict):
                parsed_docs[actual["path"]] = document
                snap = document.get("target_snapshot", document.get("source_fingerprint"))
                if isinstance(snap, str):
                    snapshots.add(snap)
        return ArtifactReference(**actual)

    explicit_refs: list[dict[str, Any]] = []
    for reference in value.get("artifacts", ()):
        explicit_refs.append(retain(reference).as_dict())
    for output in outputs.values():
        if isinstance(output, Mapping):
            for key in ("artifact", "index_manifest", "graph_export_artifact"):
                reference = output.get(key)
                if isinstance(reference, Mapping) and "path" in reference and "sha256" in reference:
                    explicit_refs.append(retain(reference).as_dict())

    snapshot = target_snapshot or value.get("target_snapshot") or value.get("source_fingerprint")
    if snapshot is None:
        if len(snapshots) > 1:
            raise ValueError("synthetic handoff target snapshots disagree")
        snapshot = next(iter(snapshots), "fixture-snapshot")
    snapshot = str(snapshot)
    source_fp = str(value.get("source_fingerprint") or snapshot)
    raw_status = str(value.get("status") or "ACCEPTED")
    if raw_status in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}:
        admission_status = "ACCEPTED"
        completion = str(value.get("completion_status") or raw_status)
    elif raw_status in {"FAILED", "PARTIAL_FAILURE", "CANCELLED"}:
        from appsec_review.interchange import AdmissionStatus

        admission_status = next(
            (m.value for m in AdmissionStatus if m.value != "ACCEPTED"), "DISCARDED"
        )
        completion = str(value.get("completion_status") or raw_status)
    else:
        admission_status = raw_status
        completion = str(
            value.get("completion_status")
            or ("SUCCEEDED" if admission_status == "ACCEPTED" else "FAILED")
        )

    if configuration_sha256 is None:
        resolved_config_sha256, job_config_sha256 = _freeze_configuration(run_root, job_id)
    else:
        from appsec_review.runtime.configuration import configuration_snapshot

        snapshot_config = configuration_snapshot(run_root, configuration_sha256)
        resolved_config_sha256 = snapshot_config.sha256
        job_config_sha256 = frozen_job_config_sha256(snapshot_config.document, job_id)

    inst_dir = run_root / "jobs" / job_id / instance
    inst_dir.mkdir(parents=True, exist_ok=True)
    raw_attempt = str(value.get("attempt_id") or "")
    path_attempt = (
        relative[3]
        if len(relative) >= 4
        and relative[0] == "jobs"
        and relative[1] == job_id
        and relative[2] == instance
        and ATTEMPT_DIR_RE.fullmatch(relative[3])
        else None
    )
    if path_attempt is not None and not (inst_dir / path_attempt / "status.json").exists():
        attempt_id = path_attempt
        attempt_dir = inst_dir / attempt_id
        (attempt_dir / "out").mkdir(parents=True, exist_ok=True)
    elif ATTEMPT_DIR_RE.fullmatch(raw_attempt) and not (inst_dir / raw_attempt / "status.json").exists():
        attempt_id = raw_attempt
        attempt_dir = inst_dir / attempt_id
        (attempt_dir / "out").mkdir(parents=True, exist_ok=True)
    else:
        attempt_id, attempt_dir = next_attempt_dir(inst_dir)

    unseal_tree(attempt_dir)
    started_at = str(value.get("started_at") or "2026-10-28T00:00:00+00:00")
    completed_at = str(value.get("completed_at") or "2026-10-28T00:00:01+00:00")

    gap_writer = GapStreamWriter(attempt_dir / "gaps.jsonl", job_id=job_id)
    raw_top_gaps = value.get("gaps")
    if isinstance(raw_top_gaps, (list, tuple)):
        for gap_item in raw_top_gaps:
            gap_writer.write(gap_item)

    unit_meta: list[tuple[str, str, str, Any, str | None, CoverageDisposition, tuple[str, ...]]] = []
    for unit_id, output in outputs.items():
        step_id, task_id = unit_id.split(".", 1) if "." in unit_id else ("fixture", unit_id)
        outcome_unit_id = f"{step_id}.{task_id}"
        u_dir = unit_step_dir(attempt_dir, outcome_unit_id)
        u_res_path = u_dir / "result.json"
        u_stat_path = u_dir / "status.json"
        atomic_json(u_res_path, output)
        u_res_sha = file_sha256(u_res_path)
        atomic_json(
            u_stat_path,
            {
                "unit_id": outcome_unit_id,
                "step_id": step_id,
                "task_id": task_id,
                "status": "SUCCEEDED",
                "result_sha256": u_res_sha,
            },
        )
        unit_gaps = output.get("gaps", ()) if isinstance(output, Mapping) else ()
        unit_gap_ids: list[str] = []
        if isinstance(unit_gaps, (list, tuple)):
            for gap_item in unit_gaps:
                unit_gap_ids.append(gap_writer.write(gap_item, unit_id=outcome_unit_id).gap_id)
        prod_status = (
            str(output["terminal_status"])
            if isinstance(output, Mapping) and output.get("terminal_status") is not None
            else None
        )
        cov_summary = classify_producer_status(prod_status, has_gaps=bool(unit_gap_ids))
        unit_meta.append(
            (
                outcome_unit_id,
                step_id,
                task_id,
                output,
                prod_status,
                cov_summary.disposition,
                tuple(dict.fromkeys(unit_gap_ids)),
            )
        )
    gap_writer.close()

    published_artifacts = _materialize_attempt_outputs(
        run_root, attempt_dir, job_id, outputs, explicit_refs, parsed_docs
    )

    upstream_sha_map = {str(k): str(v) for k, v in dict(value.get("upstream_handoff_sha256", {})).items()}
    upstream_attempts: dict[str, dict[str, str]] = {}
    for up_job in upstream_sha_map:
        if up_job.startswith("job_"):
            cur = resolve_current_attempt(run_root, up_job, "default")
            if cur is not None:
                upstream_attempts[up_job] = {"default": cur.name}

    impl_id = str(value.get("implementation_identity") or "fixture-implementation/1")
    schema_id = str(value.get("schema_identity") or "fixture-schema/1")
    logical_attempt_id = str(value.get("attempt_id") or attempt_id)

    imm_claim_path = attempt_dir / "claim.json"
    prior_imm_claim = (
        json.loads(imm_claim_path.read_text(encoding="utf-8")) if imm_claim_path.is_file() else {}
    )
    atomic_json(
        imm_claim_path,
        {
            **prior_imm_claim,
            "schema": "appsec-review/attempt-claim/2",
            "run_id": run_root.name,
            "job_id": job_id,
            "attempt_id": attempt_id,
            "attempt_path": attempt_dir.relative_to(run_root).as_posix(),
            "source_fingerprint": source_fp,
            "evidence_target_snapshot": snapshot,
            "resolved_config_sha256": resolved_config_sha256,
            "job_config_sha256": job_config_sha256,
            "implementation_identity": impl_id,
            "schema_identity": schema_id,
            "input_identity": None,
            "upstream_attempts": upstream_attempts,
            "upstream_handoffs": upstream_sha_map,
            "started_at": started_at,
        },
    )

    imm_result_path = attempt_dir / "result.json"
    result_doc: dict[str, Any] = {
        "status": completion,
        "terminal_status": completion,
        "attempt_id": logical_attempt_id,
        "completed_at": completed_at,
        "outputs": outputs,
        "source_fingerprint": source_fp,
        "target_snapshot": snapshot,
    }
    atomic_json(imm_result_path, result_doc)

    status_payload = write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance=instance,
        attempt_id=attempt_id,
        terminal_status=completion,
        source_fingerprint=source_fp,
        job_config_sha256=job_config_sha256,
        resolved_config_sha256=resolved_config_sha256,
        started_at=started_at,
        completed_at=completed_at,
        duration_ms=1000,
        gap_count=gap_writer.gap_count,
        retryable_gap_count=gap_writer.retryable_gap_count,
        published_artifacts=published_artifacts,
    )
    status_payload = {
        **status_payload,
        "status": completion,
        "implementation_identity": impl_id,
        "schema_identity": schema_id,
        "upstream_handoff_sha256": upstream_sha_map,
    }
    atomic_json(
        attempt_dir / "outcomes.json",
        {
            "schema": "appsec-review/unit-outcomes/1",
            "outcomes": [
                {
                    "unit_id": uid,
                    "step_id": sid,
                    "task_id": tid,
                    "status": pstat,
                    "disposition": disp,
                    "gap_ids": list(gids),
                }
                for uid, sid, tid, _out, pstat, disp, gids in unit_meta
            ],
        },
    )
    atomic_json(attempt_dir / "status.json", status_payload)
    if admission_status == "ACCEPTED" and completion in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}:
        flip_current_symlink(inst_dir, attempt_id)

    if path.resolve() == (attempt_dir / "status.json").resolve():
        return path

    for ref in _collect_run_artifacts(run_root, result_doc):
        retain(ref)

    envelope_attempt = (
        path.parent
        if "attempts" in relative and path.parent.resolve() != attempt_dir.resolve()
        else attempt_dir
    )
    unit_outcomes: list[UnitOutcome] = []
    if envelope_attempt.resolve() != attempt_dir.resolve():
        for outcome_unit_id, step_id, task_id, output, prod_status, disp_val, gap_ids in unit_meta:
            legacy_u_dir = envelope_attempt / "steps" / step_id / "tasks" / task_id
            l_res = legacy_u_dir / "result.json"
            l_stat = legacy_u_dir / "status.json"
            atomic_json(l_res, output)
            l_sha = file_sha256(l_res)
            atomic_json(
                l_stat,
                {
                    "unit_id": outcome_unit_id,
                    "step_id": step_id,
                    "task_id": task_id,
                    "status": "SUCCEEDED",
                    "result_sha256": l_sha,
                },
            )
            u_res_ref = retain({"path": l_res.relative_to(run_root).as_posix(), "sha256": l_sha})
            u_stat_ref = retain(
                {"path": l_stat.relative_to(run_root).as_posix(), "sha256": file_sha256(l_stat)}
            )
            unit_outcomes.append(
                UnitOutcome(
                    unit_id=outcome_unit_id,
                    execution_status="SUCCEEDED",
                    producer_status=prod_status,
                    coverage_disposition=disp_val,
                    result_reference=u_res_ref,
                    status_reference=u_stat_ref,
                    gap_ids=gap_ids,
                )
            )
        env_claim_path = envelope_attempt / "claim.json"
        prior_env_claim = (
            json.loads(env_claim_path.read_text(encoding="utf-8")) if env_claim_path.is_file() else {}
        )
        atomic_json(
            env_claim_path,
            {
                **prior_env_claim,
                "run_id": run_root.name,
                "job_id": job_id,
                "attempt_id": value.get("attempt_id", envelope_attempt.name),
                "attempt_path": envelope_attempt.relative_to(run_root).as_posix(),
                "source_fingerprint": source_fp,
                "resolved_config_sha256": resolved_config_sha256,
                "input_identity": None,
                "upstream_handoffs": upstream_sha_map,
            },
        )
        retain({"path": env_claim_path.relative_to(run_root).as_posix(), "sha256": file_sha256(env_claim_path)})
        env_res_path = envelope_attempt / "result.json"
        if not env_res_path.is_file():
            atomic_json(env_res_path, {"status": completion, "outputs": outputs})
        for ref in _collect_run_artifacts(run_root, json.loads(env_res_path.read_text(encoding="utf-8"))):
            retain(ref)
        retain({"path": env_res_path.relative_to(run_root).as_posix(), "sha256": file_sha256(env_res_path)})
    else:
        for outcome_unit_id, _step_id, _task_id, _output, prod_status, disp_val, gap_ids in unit_meta:
            u_dir = unit_step_dir(attempt_dir, outcome_unit_id)
            u_res_path = u_dir / "result.json"
            u_stat_path = u_dir / "status.json"
            u_res_ref = retain(
                {"path": u_res_path.relative_to(run_root).as_posix(), "sha256": file_sha256(u_res_path)}
            )
            u_stat_ref = retain(
                {"path": u_stat_path.relative_to(run_root).as_posix(), "sha256": file_sha256(u_stat_path)}
            )
            unit_outcomes.append(
                UnitOutcome(
                    unit_id=outcome_unit_id,
                    execution_status="SUCCEEDED",
                    producer_status=prod_status,
                    coverage_disposition=disp_val,
                    result_reference=u_res_ref,
                    status_reference=u_stat_ref,
                    gap_ids=gap_ids,
                )
            )
        env_res_path = imm_result_path
        retain({"path": imm_claim_path.relative_to(run_root).as_posix(), "sha256": file_sha256(imm_claim_path)})
        retain({"path": imm_result_path.relative_to(run_root).as_posix(), "sha256": file_sha256(imm_result_path)})

    has_gaps = gap_writer.gap_count > 0 or completion in {"PARTIAL", "COMPLETED_WITH_GAPS", "DEGRADED"}
    disp = CoverageDisposition.PARTIAL if has_gaps else CoverageDisposition.COMPLETE
    coverage = CoverageSummary(
        disposition=disp,
        gap_count=max(gap_writer.gap_count, int(has_gaps)),
        retry_required=gap_writer.retryable_gap_count > 0,
    ).as_dict()
    outcomes_path = envelope_attempt / "outcomes.json"
    atomic_json(
        outcomes_path,
        {
            "schema": OUTCOMES_SCHEMA,
            "run_id": run_root.name,
            "job_id": job_id,
            "attempt_id": logical_attempt_id,
            "target_snapshot": snapshot,
            "coverage": coverage,
            "units": [item.as_dict() for item in unit_outcomes],
            "gaps": [],
        },
    )
    outcomes_ref = retain(
        {"path": outcomes_path.relative_to(run_root).as_posix(), "sha256": file_sha256(outcomes_path)}
    ).as_dict()
    contract_sha256 = hashlib.sha256(
        canonical_json({"job_id": job_id, "artifacts": [a.name for a in ARTIFACTS_BY_JOB.get(job_id, ())]})
    ).hexdigest()
    resolving_paths = {
        **dict(value.get("resolving_paths", {})),
        "attempt": envelope_attempt.relative_to(run_root).as_posix(),
        "result": env_res_path.relative_to(run_root).as_posix(),
    }
    handoff: dict[str, Any] = {
        **dict(value),
        "schema": HANDOFF_SCHEMA,
        "run_id": run_root.name,
        "job_id": job_id,
        "attempt_id": logical_attempt_id,
        "status": admission_status,
        "execution_status": str(value.get("execution_status") or "SUCCEEDED"),
        "completion_status": completion,
        "outputs": outputs,
        "artifacts": list(artifacts.values()),
        "upstream_handoff_sha256": upstream_sha_map,
        "resolved_config_sha256": resolved_config_sha256,
        "job_config_sha256": job_config_sha256,
        "source_fingerprint": source_fp,
        "target_snapshot": snapshot,
        "implementation_identity": impl_id,
        "schema_identity": schema_id,
        "validation_identity": value.get("validation_identity", "fixture-validator/1"),
        "tool_identity": value.get("tool_identity", {"fixture": "1"}),
        "input_identity": value.get("input_identity"),
        "input_manifest": value.get("input_manifest"),
        "dataset_contract_sha256": value.get("dataset_contract_sha256", contract_sha256),
        "coverage": coverage,
        "outcomes": outcomes_ref,
        "resolving_paths": resolving_paths,
        "started_at": started_at,
        "completed_at": completed_at,
    }
    handoff["input_set_sha256"] = input_set_sha256(handoff_input_projection(handoff))
    try:
        decoded = decode_handoff(handoff, accepted_only=(handoff["status"] == "ACCEPTED"))
    except ValueError:
        fallback = {
            **handoff,
            "started_at": "2026-10-28T00:00:00+00:00",
            "completed_at": "2026-10-28T00:00:01+00:00",
        }
        decoded = decode_handoff(fallback, accepted_only=(handoff["status"] == "ACCEPTED"))
        if "started_at" in value:
            decoded["started_at"] = started_at
        if "completed_at" in value:
            decoded["completed_at"] = completed_at
    atomic_json(path, decoded)
    return path


def write_claimed_handoffs(attempt_root: Path, upstream: Mapping[str, str]) -> None:
    """Record explicit upstream identities in the attempt claim, where ``JobContext`` reads them."""
    atomic_json(Path(attempt_root) / "claim.json", {
        "schema": "appsec-review/attempt-claim/2", "upstream_attempts": {},
        "upstream_handoffs": dict(upstream)})
