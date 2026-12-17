"""Verify the live deployment and optionally a completed production run."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tomllib
import urllib.request
from collections import Counter
from collections.abc import Mapping
from datetime import datetime


WORKSPACE_QUERY = """
query VerifyDeployment {
  repositoriesOrError {
    __typename
    ... on RepositoryConnection {
      nodes {
        name
        location { name }
        pipelines { name }
        schedules {
          name
          cronSchedule
          executionTimezone
          scheduleState { status }
        }
        sensors { name sensorState { status } }
      }
    }
    ... on PythonError { message }
  }
}
"""

RUN_QUERY = """
query VerifyRun($runId: ID!) {
  runOrError(runId: $runId) {
    __typename
    ... on Run {
      runId
      status
      pipelineName
      tags { key value }
      stepStats { stepKey status }
    }
    ... on RunNotFoundError { message }
    ... on PythonError { message }
  }
}
"""


def request_json(url: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def _job_enabled(job_id: str, job: Mapping) -> bool:
    settings = job.get("settings") or {}
    enabled = settings.get("enabled", True)
    if not isinstance(enabled, bool):
        raise SystemExit(f"jobs.{job_id}.settings.enabled must be a boolean")
    return enabled


def _workspace(url: str, document: dict) -> dict:
    request_json(f"{url}/server_info")
    payload = request_json(f"{url}/graphql", {"query": WORKSPACE_QUERY})
    result = payload.get("data", {}).get("repositoriesOrError", {})
    if result.get("__typename") != "RepositoryConnection":
        raise SystemExit(f"Dagster repository query failed: {result}")
    nodes = result.get("nodes", [])
    location = next(
        (node for node in nodes if node.get("location", {}).get("name") == "appsec_review"),
        None,
    )
    if location is None:
        raise SystemExit("Dagster code location appsec_review is not connected")
    jobs = sorted(item["name"] for item in location["pipelines"])
    schedules = sorted(location["schedules"], key=lambda item: item["name"])
    sensors = sorted(location["sensors"], key=lambda item: item["name"])
    active_jobs = {
        job_id: value for job_id, value in document["jobs"].items()
        if _job_enabled(job_id, value)
    }
    composed = ["wave1_review", "wave1_error_state"]
    if "job_review_data_indexing" in active_jobs and "job_cbmc_analysis" not in active_jobs:
        owasp_dyn = (active_jobs.get("job_owasp_control_assessment", {}).get("settings") or {}).get("dynamic_authorized")
        if not owasp_dyn:
            composed.append("wave1_collection")
    if "job_ci_configuration_analysis" in active_jobs:
        composed.append("ci_configuration_review")
    if "job_project_build" in active_jobs:
        composed.append("project_build_review")
    expected_jobs = sorted([*(value["name"] for value in active_jobs.values()), *composed])
    expected_schedules = sorted(
        ({
            "name": f"{value['name']}_schedule",
            "cronSchedule": value["schedule"]["cron"],
            "executionTimezone": value["schedule"]["timezone"],
            "scheduleState": {"status": "RUNNING" if value["schedule"]["enabled"] else "STOPPED"},
        } for value in active_jobs.values() if "schedule" in value),
        key=lambda item: item["name"],
    )
    expected_sensors = [{"name": name, "sensorState": {"status": "RUNNING"}}
                        for name in ("wave1_canceled_state", "wave1_failure_state",
                                     "wave1_step_failure_state")]
    if jobs != expected_jobs or schedules != expected_schedules or sensors != expected_sensors:
        raise SystemExit(
            "semantic definition mismatch: "
            f"expected jobs={expected_jobs}, schedules={expected_schedules}, sensors={expected_sensors}; "
            f"found jobs={jobs}, schedules={schedules}, sensors={sensors}"
        )
    return {
        "webserver": "healthy",
        "code_location": "appsec_review",
        "jobs": jobs,
        "schedules": schedules,
        "sensors": sensors,
    }


def _relative(repository: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(repository.resolve()).as_posix()
    except ValueError:
        return str(path.resolve())


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_file_identity(run_root: Path, identity: Mapping, *, base: Path | None = None) -> None:
    relative = identity.get("path", identity.get("uri"))
    expected = identity.get("sha256")
    if not isinstance(relative, str) or not isinstance(expected, str):
        raise SystemExit(f"file identity is incomplete: {identity}")
    path = (base if base is not None else run_root) / relative
    if not path.is_file() or _sha256_path(path) != expected:
        raise SystemExit(f"file identity does not resolve: {relative}")


def _verify_required_language_receipt(run_root: Path, receipt: Mapping) -> dict:
    family = str(receipt.get("family", "unknown"))
    capture = receipt.get("capture_provenance", {})
    if not isinstance(capture, Mapping) or not capture.get("complete"):
        raise SystemExit(f"{family} build capture provenance is incomplete")
    zero_fields = (
        "failed_exec_events", "redacted_exec_events", "redacted_tool_calls",
        "unreconciled_tool_calls",
    )
    if any(int(capture.get(field, 0)) != 0 for field in zero_fields):
        raise SystemExit(f"{family} build capture contains failed, redacted, or unmatched evidence")
    if int(capture.get("process_exec_events", 0)) < 1 or int(capture.get("envp_events", 0)) < 1:
        raise SystemExit(f"{family} build capture is missing process-exec or envp evidence")
    required_tool_kinds = {"dotnet": {"build-driver", "compiler"}}
    observed_tool_kinds = set(capture.get("observed_tool_kinds", ()))
    if not required_tool_kinds.get(family, set()).issubset(observed_tool_kinds):
        raise SystemExit(f"{family} build capture is missing required observed tool kinds")

    invocations = list(receipt.get("tool_invocations", ()))
    if not invocations or any(
        int(item.get("evidence", {}).get("process_exec", {}).get("count", 0)) < 1
        for item in invocations
    ):
        raise SystemExit(f"{family} published tool invocation lacks successful process-exec evidence")

    commands = list(receipt.get("commands", ()))
    if not commands:
        raise SystemExit(f"{family} receipt does not contain a captured build command")
    command_capture_hashes = {
        str(command.get("execution_capture", {}).get("sha256", "")) for command in commands
    }
    if any(str(item.get("evidence", {}).get("capture_record_sha256", ""))
           not in command_capture_hashes for item in invocations):
        raise SystemExit(f"{family} tool invocation does not resolve to a captured command")
    secret_findings = 0
    connect_events = 0
    for command in commands:
        if command.get("exit_code") != 0 or command.get("timed_out"):
            raise SystemExit(f"{family} captured build command was not successful")
        for stream in ("stdout", "stderr"):
            stream_identity = command.get(stream, {})
            if stream_identity.get("truncated"):
                raise SystemExit(f"{family} captured build {stream} was truncated")
            _verify_file_identity(run_root, stream_identity)
            if isinstance(stream_identity.get("diagnostic_tail"), Mapping):
                _verify_file_identity(run_root, stream_identity["diagnostic_tail"])
        _verify_file_identity(run_root, command.get("protected_argv", {}))
        execution = command.get("execution_capture", {})
        if (not execution.get("complete") or not execution.get("envp_captured") or
                execution.get("events", {}).get("capped") or
                execution.get("tool_calls", {}).get("capped")):
            raise SystemExit(f"{family} execution capture is incomplete or capped")
        _verify_file_identity(run_root, execution)
        _verify_file_identity(run_root, execution.get("events", {}))
        scan = execution.get("secret_scan", {})
        if scan.get("scanner") != "tool-gitleaks" or scan.get("coverage_gap") or scan.get("exit_code") != 0:
            raise SystemExit(f"{family} execution-capture secret scan did not succeed")
        _verify_file_identity(run_root, scan.get("execution", {}))
        _verify_file_identity(run_root, scan.get("report", {}))
        findings = execution.get("secret_findings", {})
        _verify_file_identity(run_root, findings)
        secret_findings += int(findings.get("count", 0))
        connect_events += int(execution.get("events", {}).get("counts", {}).get("connect", 0))
        capture_base = run_root / Path(str(execution["path"])).parent
        for invocation in invocations:
            if (str(invocation.get("evidence", {}).get("capture_record_sha256", "")) !=
                    str(execution.get("sha256", ""))):
                continue
            tool_call = invocation.get("evidence", {}).get("tool_call")
            if isinstance(tool_call, Mapping):
                _verify_file_identity(run_root, tool_call, base=capture_base)
                tool_record_path = capture_base / str(tool_call["uri"])
                tool_record = json.loads(tool_record_path.read_text(encoding="utf-8"))
                for stream_name in ("stdout", "stderr"):
                    stream = tool_record.get(stream_name, {})
                    if (stream.get("truncated") or stream.get("storage") != "complete-file" or
                            int(stream.get("retained_bytes", -1)) != int(stream.get("bytes", -2))):
                        raise SystemExit(
                            f"{family} tool-call {stream_name} is not a complete retained file")
                    _verify_file_identity(run_root, stream, base=tool_record_path.parent)
    if secret_findings:
        raise SystemExit(f"{family} execution capture contains secret findings")
    if connect_events < 1:
        raise SystemExit(f"{family} execution capture did not observe expected egress connects")

    for artifact in receipt.get("artifacts", ()):
        _verify_file_identity(run_root, artifact)
    for identity_name in ("workspace_manifest", "link_database"):
        _verify_file_identity(run_root, receipt.get(identity_name, {}))
    workspace = run_root / str(receipt.get("workspace", ""))
    for project in receipt.get("project_topology", ()):
        _verify_file_identity(run_root, project, base=workspace)

    return {
        "build_unit_id": receipt.get("build_unit_id"),
        "terminal_status": receipt.get("terminal_status"),
        "gaps": receipt.get("gaps", []),
        "capture_complete": True,
        "observed_tool_kinds": sorted(observed_tool_kinds),
        "process_exec_events": int(capture.get("process_exec_events", 0)),
        "envp_events": int(capture.get("envp_events", 0)),
        "connect_events": int(capture.get("connect_events", 0)),
        "secret_findings": secret_findings,
        "artifact_kinds": sorted({str(item.get("kind")) for item in receipt.get("artifacts", ())}),
    }


def _run(url: str, run_id: str, repository: Path, document: dict,
         required_families: tuple[str, ...]) -> dict:
    payload = request_json(
        f"{url}/graphql",
        {"query": RUN_QUERY, "variables": {"runId": run_id}},
    )
    run = payload.get("data", {}).get("runOrError", {})
    if run.get("__typename") != "Run":
        raise SystemExit(f"Dagster run query failed: {run}")
    if run.get("status") != "SUCCESS":
        raise SystemExit(f"Dagster run is not successful: {run}")
    tags = {item["key"]: item["value"] for item in run.get("tags", [])}
    application_run_id = tags.get("appsec/application_run_id")
    if run.get("pipelineName") in {
        "wave1_review", "ci_configuration_review", "project_build_review", "model_connectivity",
        "image_pin_verification", "artifact_indexing", "artifact_security_analysis", "codeql_analysis",
    }:
        if not application_run_id:
            raise SystemExit("Dagster Wave 1 run does not contain the application run id")
        runs_dir = repository / document["runtime"]["runs_dir"]
        run_root = runs_dir / application_run_id
        orchestration_path = run_root / "data" / "orchestration" / "dagster" / f"{run_id}.json"
        orchestration_receipt = (
            json.loads(orchestration_path.read_text(encoding="utf-8"))
            if orchestration_path.is_file() else None
        )
        if orchestration_receipt is not None and (
                orchestration_receipt.get("status") != "SUCCEEDED" or
                orchestration_receipt.get("orchestrator") != {
                    "system": "dagster", "run_id": run_id
                }):
            raise SystemExit("application orchestration receipt does not link to the Dagster run")
        jobs = {}
        job_ids = (("job_model_connectivity",) if run.get("pipelineName") == "model_connectivity" else
        ("job_image_pin_verification",) if run.get("pipelineName") == "image_pin_verification" else
        ("job_target_acquisition",) if run.get("pipelineName") == "target_acquisition" else
        ("job_artifact_indexing",) if run.get("pipelineName") == "artifact_indexing" else
        ("job_artifact_security_analysis",) if run.get("pipelineName") == "artifact_security_analysis" else
        ("job_codeql_analysis",) if run.get("pipelineName") == "codeql_analysis" else (
            "job_model_connectivity",
            "job_image_pin_verification",
            "job_target_acquisition",
            "job_review_intake",
            "job_target_catalog",
            "job_target_analysis_plan",
            "job_project_build",
            "job_language_build",
            "job_artifact_indexing",
            "job_artifact_security_analysis",
            "job_cpp_compiled_analysis",
            "job_post_build_security_assessment",
            "job_evidence_collection",
            "job_codeql_analysis",
        ) if run.get("pipelineName") == "wave1_review" else ((
            "job_model_connectivity", "job_image_pin_verification", "job_target_acquisition", "job_review_intake",
            "job_target_catalog",
            "job_ci_configuration_analysis",
        ) if run.get("pipelineName") == "ci_configuration_review" else (
            "job_model_connectivity", "job_image_pin_verification", "job_target_acquisition", "job_review_intake",
            "job_target_catalog",
            "job_target_analysis_plan", "job_project_build",
            "job_language_build", "job_artifact_indexing", "job_artifact_security_analysis",
        )))
        # A disabled pre-intake gate is transparent to every composite graph.
        for gate, pipeline in (("job_image_pin_verification", "image_pin_verification"),
                               ("job_target_acquisition", "target_acquisition")):
            if run.get("pipelineName") != pipeline and not _job_enabled(gate, document["jobs"].get(gate, {})):
                job_ids = tuple(job_id for job_id in job_ids if job_id != gate)
        if run.get("pipelineName") == "wave1_review":
            step_keys = {str(item.get("stepKey", "")) for item in run.get("stepStats", [])}
            job_ids = tuple(job_id for job_id in job_ids if any(
                step_key.startswith(f"{document['jobs'][job_id]['name']}__")
                for step_key in step_keys))
            if not job_ids:
                raise SystemExit("successful Wave 1 selection did not execute an application job")
        for job_id in job_ids:
            pointer_path = run_root / "data" / "jobs" / job_id / "latest.json"
            pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
            handoff_path = run_root / pointer["handoff_path"]
            actual_hash = hashlib.sha256(handoff_path.read_bytes()).hexdigest()
            if actual_hash != pointer["handoff_sha256"]:
                raise SystemExit(f"{job_id} handoff pointer does not resolve")
            handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
            attempt = handoff_path.parent
            status_path = attempt / "status.json"
            result_path = attempt / "result.json"
            status = json.loads(status_path.read_text(encoding="utf-8"))
            result = json.loads(result_path.read_text(encoding="utf-8"))
            accepted_statuses = {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
            if (status.get("status") not in accepted_statuses or
                    result.get("status") not in accepted_statuses or handoff.get("status") != "ACCEPTED"):
                raise SystemExit(f"{job_id} application receipts are not accepted")
            if status.get("orchestration", {}).get("system") != "dagster":
                raise SystemExit(f"{job_id} accepted attempt lacks its originating Dagster link")
            publication_units = {
                "job_model_connectivity": "publication.publish_handoff",
                "job_image_pin_verification": "publication.publish_handoff",
                "job_target_acquisition": "publication.publish_handoff",
                "job_review_intake": "publish_intake.publish_handoff",
                "job_target_catalog": "publish_catalog.publish_handoff",
                "job_target_analysis_plan": "plan_acceptance.publish_handoff",
                "job_project_build": "acceptance.publish_handoff",
                "job_language_build": "acceptance.publish_handoff",
                "job_artifact_indexing": "acceptance.publish_handoff",
                "job_artifact_security_analysis": "acceptance.publish_handoff",
                "job_cpp_compiled_analysis": "acceptance.publish_handoff",
                "job_post_build_security_assessment": "publication.publish_handoff",
                "job_evidence_collection": "evidence_publication.publish_handoff",
                "job_codeql_analysis": "acceptance.publish_handoff",
                "job_ci_configuration_analysis": "ci_coverage.publish_handoff",
            }
            publication = result.get("outputs", {}).get(publication_units[job_id], {})
            job_report = {
                "attempt_id": handoff["attempt_id"],
                "handoff_sha256": actual_hash,
                "status_receipt": _relative(repository, status_path),
                "result_receipt": _relative(repository, result_path),
                "handoff_receipt": _relative(repository, handoff_path),
                "status": status["status"],
                "unit_count": len(result["units"]),
                "unit_status_counts": dict(sorted(Counter(
                    value["status"] for value in result["units"].values()).items())),
                "gap_count": len(publication.get("gaps", [])),
            }
            if job_id == "job_evidence_collection" and isinstance(publication.get("dispositions"), list):
                job_report["tool_dispositions"] = [
                    {
                        "tool_id": item["tool_id"],
                        "shard_id": item["shard_id"],
                        "terminal_status": item["terminal_status"],
                        "record_count": item["record_count"],
                        "checkpoint_reused": item["checkpoint_reused"],
                        "index_reused": item["index_reused"],
                    }
                    for item in publication["dispositions"]
                ]
                job_report["reuse_summary"] = {
                    "checkpoint_reused": sum(bool(item.get("checkpoint_reused"))
                                             for item in publication["dispositions"]),
                    "index_reused": sum(bool(item.get("index_reused"))
                                        for item in publication["dispositions"]),
                }
                job_report["gaps"] = publication.get("gaps", [])
                job_report["index_manifest"] = publication.get("index_manifest")
                scans = [value for key, value in result["units"].items() if key.endswith("_scan")]
                boundaries = []
                for receipt in scans:
                    boundaries.extend(((datetime.fromisoformat(receipt["started_at"]), 1),
                                       (datetime.fromisoformat(receipt["completed_at"]), -1)))
                active = peak = 0
                for _, delta in sorted(boundaries, key=lambda value: (value[0], value[1])):
                    active += delta
                    peak = max(peak, active)
                indexes = [value for key, value in result["units"].items() if key.endswith("_index")]
                barrier = result["units"]["evidence_publication.assemble_manifest"]
                latest_index = max(datetime.fromisoformat(value["completed_at"]) for value in indexes)
                barrier_start = datetime.fromisoformat(barrier["started_at"])
                job_report["concurrency_proof"] = {
                    "scanner_interval_count": len(scans),
                    "observed_peak_overlapping_scanners": peak,
                    "latest_producer_index_completed_at": latest_index.isoformat(),
                    "manifest_started_at": barrier_start.isoformat(),
                    "manifest_waited_for_all_producer_indexes": barrier_start >= latest_index,
                }
            if job_id == "job_language_build":
                receipt_path = run_root / publication["artifact"]["path"]
                receipt_set = json.loads(receipt_path.read_text(encoding="utf-8"))
                receipts = list(receipt_set.get("receipts", ()))
                native = [item for item in receipts if item.get("family") == "native"]
                successful = [item for item in native if item.get("terminal_status") == "SUCCEEDED"]
                jvm = [item for item in receipts if item.get("family") == "java"]
                successful_jvm = [item for item in jvm if item.get("terminal_status") == "SUCCEEDED"]
                wasm = [item for item in receipts if item.get("producer")]
                successful_wasm = [item for item in wasm if item.get("terminal_status") == "SUCCEEDED"]
                required_receipt_reports = []
                if run.get("pipelineName") == "wave1_review":
                    for required_family in required_families:
                        matching = [item for item in receipts
                                    if item.get("family") == required_family]
                        if not matching or any(item.get("terminal_status") != "SUCCEEDED" or
                                               item.get("gaps") for item in matching):
                            raise SystemExit(
                                "live Wave 1 acceptance did not produce zero-gap successful "
                                f"{required_family} build receipts")
                        required_receipt_reports.extend(
                            _verify_required_language_receipt(run_root, item) for item in matching
                        )
                family_status = {}
                for family in ("native", "rust", "go", "java", "node", "dotnet", "python", "php"):
                    values = [item for item in receipts if item.get("family") == family]
                    family_status[family] = {
                        "receipt_count": len(values),
                        "disposition_counts": dict(sorted(Counter(
                            str(item.get("terminal_status", "UNKNOWN")) for item in values).items())),
                        "artifact_count": sum(len(item.get("artifacts", ())) for item in values),
                        "command_count": sum(len(item.get("commands", ())) for item in values),
                        "gap_count": sum(len(item.get("gaps", ())) for item in values),
                    }
                family_status["wasm"] = {
                    "receipt_count": len(wasm),
                    "disposition_counts": dict(sorted(Counter(
                        str(item.get("terminal_status", "UNKNOWN")) for item in wasm).items())),
                    "artifact_count": sum(len(item.get("artifacts", ())) for item in wasm),
                    "command_count": sum(len(item.get("commands", ())) for item in wasm),
                    "gap_count": sum(len(item.get("gaps", ())) for item in wasm),
                }
                job_report["language_build"] = {
                    "receipt_count": len(receipts),
                    "families": family_status,
                    "native_receipt_count": len(native),
                    "successful_native_count": len(successful),
                    "artifact_count": sum(len(item.get("artifacts", ())) for item in native),
                    "protected_command_set_count": sum(
                        isinstance(item.get("protected_compile_commands"), Mapping) for item in successful),
                    "checkpoint_reused": sum(bool(item.get("checkpoint_reused")) for item in successful),
                    "jvm_receipt_count": len(jvm),
                    "successful_jvm_count": len(successful_jvm),
                    "jvm_artifact_count": sum(len(item.get("artifacts", ())) for item in jvm),
                    "jvm_command_count": sum(len(item.get("commands", ())) for item in jvm),
                    "jvm_tool_invocation_count": sum(len(item.get("tool_invocations", ())) for item in jvm),
                    "jvm_protected_provenance_count": sum(
                        isinstance(item.get("protected_tool_invocations"), Mapping) for item in successful_jvm),
                    "jvm_checkpoint_reused": sum(bool(item.get("checkpoint_reused")) for item in successful_jvm),
                    "wasm_receipt_count": len(wasm),
                    "successful_wasm_count": len(successful_wasm),
                    "wasm_producer_counts": dict(sorted(Counter(
                        str(item.get("producer", "unknown")) for item in wasm).items())),
                    "wasm_artifact_count": sum(len(item.get("artifacts", ())) for item in wasm),
                    "wasm_checkpoint_reused": sum(bool(item.get("checkpoint_reused")) for item in successful_wasm),
                    "required_receipts": required_receipt_reports,
                    "gaps": receipt_set.get("gaps", []),
                }
            if job_id == "job_artifact_indexing":
                summary_path = run_root / publication["artifact"]["path"]
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
                manifest_path = run_root / publication["index_manifest"]["path"]
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                artifact_shards = [item for item in manifest["indexes"]
                                   if item.get("name") == "artifacts"]
                job_report["artifact_indexing"] = {
                    "artifact_shard_count": summary["artifact_shard_count"],
                    "manifest_artifact_shard_count": len(artifact_shards),
                    "reused_shard_count": summary["reused_shard_count"],
                    "manifest_sha256": publication["index_manifest"]["sha256"],
                    "all_artifact_shards_preserved": (
                        len(artifact_shards) == summary["artifact_shard_count"]
                    ),
                }
            if job_id == "job_artifact_security_analysis":
                summary_path = run_root / publication["artifact"]["path"]
                if hashlib.sha256(summary_path.read_bytes()).hexdigest() != publication["artifact"]["sha256"]:
                    raise SystemExit("artifact-security accepted analysis hash does not resolve")
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
                manifest_path = run_root / publication["index_manifest"]["path"]
                if hashlib.sha256(manifest_path.read_bytes()).hexdigest() != publication["index_manifest"]["sha256"]:
                    raise SystemExit("artifact-security index manifest hash does not resolve")
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                shards = [item for item in manifest["indexes"] if item.get("name") == "observations"
                          and item.get("shard_id") == "artifact-security"]
                if len(shards) != 1:
                    raise SystemExit("artifact-security manifest does not contain its exact observation shard")
                shard_path = run_root / shards[0]["relative_path"]
                if hashlib.sha256(shard_path.read_bytes()).hexdigest() != shards[0]["sha256"]:
                    raise SystemExit("artifact-security observation shard hash does not resolve")
                evidence_count = 0
                with sqlite3.connect(f"file:{shard_path.as_posix()}?mode=ro", uri=True) as database:
                    for (payload_json,) in database.execute(
                            "SELECT payload_json FROM entities WHERE kind = 'tool_observation'"):
                        payload = json.loads(payload_json)
                        for identity in payload.get("evidence_identities", ()):
                            evidence_path = run_root / identity["relative_path"]
                            if (not evidence_path.is_file() or
                                    hashlib.sha256(evidence_path.read_bytes()).hexdigest() != identity["sha256"]):
                                raise SystemExit("artifact-security raw evidence identity does not resolve")
                            evidence_count += 1
                if evidence_count < summary["observation_count"] * 2:
                    raise SystemExit("artifact-security observations are missing stdout/stderr identities")
                job_report["artifact_security_analysis"] = {
                    "artifact_count": summary["artifact_count"],
                    "observation_count": summary["observation_count"],
                    "capability_statuses": {key: value["terminal_status"]
                                            for key, value in summary["capabilities"].items()},
                    "gap_count": len(summary.get("gaps", [])),
                    "raw_evidence_identity_count": evidence_count,
                    "manifest_sha256": publication["index_manifest"]["sha256"],
                    "all_raw_evidence_resolved": True,
                }
            if job_id == "job_cpp_compiled_analysis":
                summary_path = run_root / publication["artifact"]["path"]
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
                manifest_path = run_root / publication["index_manifest"]["path"]
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                cpp_shards = [item for item in manifest["indexes"]
                              if str(item.get("shard_id", "")).startswith("cpp-")]
                job_report["cpp_wave"] = {
                    "project_count": summary["project_count"],
                    "branch_count": summary["branch_count"],
                    "physical_shard_count": summary["physical_shard_count"],
                    "cpp_shard_count": len(cpp_shards),
                    "manifest_index_count": len(manifest["indexes"]),
                    "manifest_sha256": publication["index_manifest"]["sha256"],
                    "disposition_counts": dict(sorted(Counter(
                        publication.get("dispositions", {}).values()).items())),
                    "terminal_branch_count": len(summary.get("dispositions", {})),
                    "all_cpp_shards_preserved": (
                        len(cpp_shards) == summary["project_count"] * summary["branch_count"]
                    ),
                    "all_physical_shards_preserved": (
                        len(manifest["indexes"]) == summary["physical_shard_count"]
                    ),
                }
            if job_id == "job_codeql_analysis":
                summary_path = run_root / publication["artifact"]["path"]
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
                manifest_path = run_root / publication["index_manifest"]["path"]
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                shards = [item for item in manifest["indexes"]
                          if str(item.get("shard_id", "")).startswith("codeql-")]
                scopes = summary.get("scopes", [])
                successful = [item for item in scopes if item.get("terminal_status") == "SUCCEEDED"]
                if run.get("pipelineName") in {"wave1_review", "codeql_analysis"} and not successful:
                    raise SystemExit("live acceptance did not complete a CodeQL scope")
                by_language = {}
                for scope in scopes:
                    language = str(scope["language"])
                    report = by_language.setdefault(language, {
                        "scope_count": 0, "successful_scope_count": 0,
                        "sarif_result_count": 0, "observation_count": 0,
                        "gap_count": 0, "database_reused_count": 0, "query_reused_count": 0,
                        "profiles": {},
                    })
                    profile = str(scope.get("query_profile", "default"))
                    profile_report = report["profiles"].setdefault(profile, {
                        "scope_count": 0, "successful_scope_count": 0,
                        "sarif_result_count": 0, "observation_count": 0,
                        "gap_count": 0,
                    })
                    report["scope_count"] += 1
                    report["successful_scope_count"] += scope.get("terminal_status") == "SUCCEEDED"
                    report["sarif_result_count"] += int(scope.get("sarif_results", 0))
                    report["observation_count"] += int(scope.get("normalized_observations", 0))
                    report["gap_count"] += len(scope.get("gaps", []))
                    report["database_reused_count"] += bool(scope.get("database_reused"))
                    report["query_reused_count"] += bool(scope.get("query_reused"))
                    profile_report["scope_count"] += 1
                    profile_report["successful_scope_count"] += (
                        scope.get("terminal_status") == "SUCCEEDED")
                    profile_report["sarif_result_count"] += int(scope.get("sarif_results", 0))
                    profile_report["observation_count"] += int(
                        scope.get("normalized_observations", 0))
                    profile_report["gap_count"] += len(scope.get("gaps", []))
                    if scope.get("terminal_status") == "SUCCEEDED" and (
                            not scope.get("database_identity") or not scope.get("query_identity")):
                        raise SystemExit("successful CodeQL scope is missing database or query identity")
                if run.get("pipelineName") in {"wave1_review", "codeql_analysis"}:
                    configured_languages = document["jobs"]["job_codeql_analysis"]["settings"]["languages"]
                    for language, language_scopes in ((name, [scope for scope in scopes
                                                              if scope.get("language") == name])
                                                      for name in sorted(configured_languages)):
                        if not language_scopes:
                            continue
                        language_settings = configured_languages[language]
                        expected_profiles = {"default", *(item["query_id"] for item in
                            language_settings.get("additional_queries", [])), *(item["query_id"] for item in
                            language_settings.get("custom_queries", []))}
                        scope_ids = {str(scope["scope_id"]) for scope in language_scopes}
                        for scope_id in scope_ids:
                            profile_entries = {str(scope.get("query_profile", "default")): scope
                                               for scope in language_scopes
                                               if str(scope["scope_id"]) == scope_id}
                            if set(profile_entries) != expected_profiles:
                                raise SystemExit(
                                    f"{language} CodeQL scope {scope_id} profile mismatch: "
                                    f"expected={sorted(expected_profiles)} "
                                    f"actual={sorted(profile_entries)}")
                            failed_profiles = sorted(
                                name for name, scope in profile_entries.items()
                                if scope.get("terminal_status") != "SUCCEEDED" or scope.get("gaps"))
                            if failed_profiles:
                                raise SystemExit(
                                    f"{language} CodeQL scope {scope_id} did not complete "
                                    f"zero-gap profiles: {failed_profiles}")
                for shard in shards:
                    shard_path = run_root / shard["relative_path"]
                    if (not shard_path.is_file() or
                            hashlib.sha256(shard_path.read_bytes()).hexdigest() != shard["sha256"]):
                        raise SystemExit("CodeQL observation shard identity does not resolve")
                job_report["codeql"] = {
                    "scope_count": len(scopes), "successful_scope_count": len(successful),
                    "observation_count": int(summary.get("observation_count", 0)),
                    "gap_count": len(summary.get("gaps", [])),
                    "shard_count": len(shards), "languages": dict(sorted(by_language.items())),
                    "non_applicable": summary.get("non_applicable", []),
                    "manifest_sha256": publication["index_manifest"]["sha256"],
                    "all_observation_shards_resolved": True,
                }
            if job_id == "job_post_build_security_assessment":
                summary_path = run_root / publication["artifact"]["path"]
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
                manifest_path = run_root / publication["index_manifest"]["path"]
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                build_security_shards = [
                    item for item in manifest["indexes"]
                    if item.get("name") == "build_security"
                ]
                indexes = [
                    value for key, value in result["outputs"].items()
                    if key.startswith("index.")
                ]
                job_report["post_build_security"] = {
                    "case_count": summary["case_count"],
                    "shard_count": summary["shard_count"],
                    "manifest_shard_count": len(build_security_shards),
                    "rule_version": summary["rule_version"],
                    "parser_version": summary["parser_version"],
                    "normalizer_version": summary["normalizer_version"],
                    "gap_count": len(summary.get("gaps", [])),
                    "index_reused": sum(bool(value.get("index_reused")) for value in indexes),
                    "all_build_security_shards_preserved": (
                        len(build_security_shards) == summary["case_count"] == summary["shard_count"]
                    ),
                }
            if job_id == "job_ci_configuration_analysis":
                manifest_path = run_root / publication["index_manifest"]["path"]
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                ci_shards = [item for item in manifest["indexes"]
                             if str(item.get("shard_id", "")).startswith("ci_")]
                coverage = json.loads((run_root / publication["coverage"]["path"]).read_text(encoding="utf-8"))
                job_report["ci_configuration"] = {
                    "finding_count": publication["finding_count"],
                    "ci_shard_count": len(ci_shards),
                    "definitions_by_provider": coverage["definitions_by_provider"],
                    "coverage_status": coverage["coverage_status"],
                    "tool_count": len(coverage["tools"]),
                    "manifest_sha256": publication["index_manifest"]["sha256"],
                    "all_provider_tools_joined": len(coverage["tools"]) == 15,
                }
            jobs[job_id] = job_report
        step_statuses = [item["status"] for item in run.get("stepStats", [])]
        if orchestration_receipt is None and run.get("pipelineName") != "wave1_review":
            raise SystemExit("application orchestration receipt is missing")
        return {
            "dagster_run": {"run_id": run_id, "status": run["status"], "job": run["pipelineName"],
                            "step_count": len(step_statuses),
                            "step_status_counts": dict(sorted(Counter(step_statuses).items()))},
            "application_run": {"run_id": application_run_id, "jobs": jobs,
                                "orchestration_receipt": (
                                    _relative(repository, orchestration_path)
                                    if orchestration_receipt is not None else None),
                                "completion_status": (
                                    orchestration_receipt.get("completion_status")
                                    if orchestration_receipt is not None else "PARTIAL_SELECTION"),
                                "resume_decisions": (
                                    orchestration_receipt["decisions"]
                                    if orchestration_receipt is not None else [])},
        }
    if run.get("pipelineName") != "third_party_data_sync":
        raise SystemExit(f"unsupported Dagster acceptance job: {run.get('pipelineName')}")
    job_id = "job_third_party_data_sync"
    # The adapter tags each finalized job's attempt; application_attempt_id is op metadata only.
    attempt_id = tags.get(f"appsec/{job_id}/attempt")
    if not application_run_id or not attempt_id:
        raise SystemExit("Dagster run does not contain application correlation tags")

    runs_dir = repository / document["runtime"]["runs_dir"]
    attempt = runs_dir / application_run_id / "data" / "jobs" / job_id / "attempts" / attempt_id
    status_path = attempt / "status.json"
    result_path = attempt / "result.json"
    status = json.loads(status_path.read_text(encoding="utf-8"))
    result = json.loads(result_path.read_text(encoding="utf-8"))
    if status.get("status") != "SUCCEEDED" or result.get("status") != "SUCCEEDED":
        raise SystemExit(f"application receipts are not successful: status={status}, result={result}")
    if status.get("orchestration") != {"system": "dagster", "run_id": run_id,
                                       "node": "standalone__third_party_data_sync__begin",
                                       "workflow": "third_party_data_sync"}:
        raise SystemExit("application status receipt does not link to the Dagster run")

    configured = document["jobs"][job_id]
    expected_units = {
        f"{step_id}.{task_id}"
        for step_id, step in configured["steps"].items()
        for task_id in step["tasks"]
    }
    unit_statuses = {
        unit_id: receipt.get("status") for unit_id, receipt in result.get("units", {}).items()
    }
    if set(unit_statuses) != expected_units or set(unit_statuses.values()) != {"SUCCEEDED"}:
        raise SystemExit(f"application unit receipt mismatch: {unit_statuses}")

    snapshots: dict[str, dict] = {}
    for step_id, step in configured["steps"].items():
        publication = result["outputs"].get(f"{step_id}.publish")
        if publication is None:
            continue
        feed_root = repository / step["settings"]["feed_root"]
        current_path = feed_root / "current.json"
        pointer = json.loads(current_path.read_text(encoding="utf-8"))
        identity = publication["identity"]
        if pointer.get("snapshot_id") != identity.get("snapshot_id"):
            raise SystemExit(f"{step_id} current pointer does not resolve to the published identity")
        manifest = feed_root / "snapshots" / pointer["snapshot_id"] / "manifest.json"
        if not manifest.is_file():
            raise SystemExit(f"{step_id} published manifest does not resolve: {manifest}")
        snapshots[step_id] = {
            "snapshot_id": identity["snapshot_id"],
            "manifest_sha256": pointer.get("manifest_sha256"),
            "current_pointer": _relative(repository, current_path),
            "manifest": _relative(repository, manifest),
        }

    receipts = {
        unit_id: _relative(
            repository,
            attempt / "steps" / receipt["step_id"] / "tasks" / receipt["task_id"] / "status.json",
        )
        for unit_id, receipt in result["units"].items()
    }
    return {
        "dagster_run": {
            "run_id": run_id,
            "status": run["status"],
            "job": run["pipelineName"],
            "step_statuses": {item["stepKey"]: item["status"] for item in run.get("stepStats", [])},
        },
        "application_run": {
            "run_id": application_run_id,
            "attempt_id": attempt_id,
            "status": status["status"],
            "trigger": status["trigger"],
            "status_receipt": _relative(repository, status_path),
            "result_receipt": _relative(repository, result_path),
            "unit_statuses": unit_statuses,
            "unit_receipts": receipts,
            "failed_units": result.get("failed_units", []),
            "skipped_units": result.get("skipped_units", []),
        },
        "published_snapshots": snapshots,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", help="Dagster webserver URL (default http://127.0.0.1:"
                        "<APPSEC_DAGSTER_WEB_PORT, default 3000>)")
    parser.add_argument("--run-id", help="also verify this completed Dagster run and its application receipts")
    parser.add_argument("--required-family", action="append", default=[],
                        help="require zero-gap successful language-build receipts for this family")
    parser.add_argument("--evidence", type=Path, help="write the concise verification report to this path")
    args = parser.parse_args()
    from host import url_or_default

    args.url = url_or_default(parser, args.url)
    repository = Path(__file__).resolve().parents[3]
    config_path = repository / "appsec-review.toml"
    from review_run import effective_configuration
    document = effective_configuration(config_path)
    report = {"deployment": _workspace(args.url, document)}
    if args.run_id:
        report["acceptance_run"] = _run(
            args.url, args.run_id, repository, document, tuple(args.required_family))
    if args.evidence:
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        with args.evidence.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
