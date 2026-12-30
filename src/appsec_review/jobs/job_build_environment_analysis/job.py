from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import time

from appsec_review.config.loader import BuildEnvironmentSettings, parse_bounded_settings
from appsec_review.config.windows_msvc import parse_windows_msvc
from appsec_review.indexing.store import accepted_handoff
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifacts import (
    BUILD_ENVIRONMENT,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    DECLARATION_SYMBOLS,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog
from appsec_review.runtime import Job, Unit, UnitExecutor
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import canonical_json, file_sha256
from appsec_review.storage.shared import safe_path

JOB_ID = "job_build_environment_analysis"
PRODUCES = (BUILD_ENVIRONMENT,)
CONSUMES = (
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
)
SCHEMA = "appsec-review/build-environment-analysis/1"
RULES = "static-environment/1"
SECRET = re.compile(r"(?i)(?:password|passwd|secret|token|credential|private[_-]?key|api[_-]?key)")
URL_CREDENTIAL = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@")
REDACTION_ASSIGNMENT = re.compile(r"(?i)^(?:export\s+|set\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
SUPPORTED = {".sh", ".bash", ".bat", ".cmd"}
WORKFLOWS = {"wave1_review", "project_build_review"}


class BuildEnvironmentAnalysisFailed(RuntimeError):
    """The job could not read or publish the accepted environment scripts.

    Raised by the units (never by the claim-time validator): the catalog or the target custody does not
    match the claim, an accepted script is missing or its bytes changed, the reader broke its byte
    contract, or the publication exceeds the reader bound. The attempt fails and names it as
    ``error.type``; the next attempt after the cause is removed publishes.
    """


def gap_records(gaps, unit_id):
    """The artifact's bounded gap strings as ``producer-gap/1`` records for the unit result.

    ``<path>: <reason>`` gaps carry the script path as ``scope_id``; the global bounds
    (``script_count_exhausted``, ``assignment_count_exhausted``, ``internal_environment_deadline``,
    the PowerShell statement) have none. Every gap is ``producer_reported_gap``: the analysis is
    advisory and bounded by design, so none is retryable by an operator action.
    """
    records = []
    for gap in gaps:
        path, separator, reason = gap.partition(": ")
        scope = path if separator and ("/" in path or PurePosixPath(path).suffix.lower() in SUPPORTED) else None
        records.append(producer_gap(GapCode.PRODUCER_REPORTED_GAP, gap, unit_id=unit_id, scope_id=scope))
    return records


def _redaction_assignment(line: str):
    declaration = line.strip()
    quoted = re.fullmatch(r'(?i)@?set\s+"([^"]*)"', declaration)
    if quoted:
        declaration = quoted[1]
    else:
        declaration = re.sub(r"(?i)^@set\s+", "set ", declaration)
    return REDACTION_ASSIGNMENT.fullmatch(declaration)


def _assignment(line: str, *, batch: bool):
    declaration = line.strip()
    if not batch:
        return re.fullmatch(r"(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)", declaration)
    command = re.fullmatch(r"(?i)@?set\s+(.*)", declaration)
    if not command:
        return None
    declaration = command[1]
    quoted = re.fullmatch(r'"([^"]*)"', declaration)
    if quoted:
        declaration = quoted[1]
    return re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", declaration)


def redact(text: str) -> str:
    lines = []
    for original in text.splitlines(keepends=True):
        line = original.rstrip("\r\n")
        declaration = re.sub(r"(?i)^\s*(?:ENV|ARG)\s+", "", line)
        match = _redaction_assignment(declaration)
        sensitive = ((match and SECRET.search(match[1]))
                     or re.search(r"(?i)\b(?:ENV|ARG)\s+.*\b(?:password|passwd|secret|token|"
                                  r"credential|private[_-]?key|api[_-]?key)\b", line))
        lines.append(("[REDACTED assignment]" if sensitive else
                      URL_CREDENTIAL.sub(r"\1[REDACTED]@", line)) + original[len(line):])
    return "".join(lines)


def environment_contract(config, orchestration, upstream):
    """Host-authored launch identity, persisted in the signed attempt claim."""
    workflow = orchestration.get("workflow", "standalone")
    configured = config.jobs.get(JOB_ID)
    enabled = configured is not None and configured.settings.get("enabled", True)
    expected = enabled and (workflow in WORKFLOWS or JOB_ID in upstream)
    requested_mode = orchestration.get("environment_mode")
    if requested_mode not in {None, "OPTIONAL_PRIOR"}:
        raise ValueError("unsupported explicit environment mode")
    optional = requested_mode == "OPTIONAL_PRIOR"
    supplied_reference = orchestration.get("environment_reference")
    if supplied_reference is not None and (not optional or not isinstance(supplied_reference, str)
            or not re.fullmatch(r"[a-f0-9]{64}", supplied_reference)):
        raise ValueError("explicit environment reference requires optional prior mode and an exact hash")
    if optional and configured is not None and not enabled:
        raise ValueError("disabled environment producer cannot supply optional prior evidence")
    if optional and workflow in WORKFLOWS:
        raise ValueError("scheduled environment producer cannot be optional prior evidence")
    reference = upstream.get(JOB_ID)
    if optional:
        if supplied_reference is not None and reference is not None and supplied_reference != reference:
            raise ValueError("conflicting optional environment references")
        reference = supplied_reference if supplied_reference is not None else reference
        if not isinstance(reference, str) or not re.fullmatch(r"[a-f0-9]{64}", reference):
            raise ValueError("optional prior environment requires an explicitly supplied exact reference")
    mode = ("DISABLED" if configured is not None and not enabled else
            "OPTIONAL_PRIOR" if optional else "EXPECTED_CURRENT" if expected else "NOT_RUN")
    project = config.jobs.get("job_project_build")
    windows = (parse_windows_msvc(project.settings.get("windows_msvc"))
               if project and project.settings.get("enabled", True) else None)
    return {"schema": "appsec-review/build-environment-availability/1",
            **({"windows_msvc": {"enabled": True, **asdict(windows)}} if windows is not None else {}),
            "workflow": workflow, "expected_producer": JOB_ID if mode == "EXPECTED_CURRENT" else None,
            "mode": mode, "reference": reference,
            "reason": {"DISABLED": "explicit configuration disables the producer",
                       "NOT_RUN": "trusted standalone launch does not schedule the producer",
                       "OPTIONAL_PRIOR": "trusted standalone launch supplied optional prior evidence",
                       "EXPECTED_CURRENT": "workflow requires the current accepted producer"}[mode]}


def optional_prior_environment_handoffs(contract):
    if contract.get("mode") == "OPTIONAL_PRIOR" and isinstance(contract.get("reference"), str):
        return {JOB_ID: contract["reference"]}
    return {}


def planning_environment_inputs(config, run_root, source_fingerprint, orchestration, upstream):
    contract = environment_contract(config, orchestration, upstream)
    required = dict(upstream)
    if contract["mode"] == "OPTIONAL_PRIOR":
        load_environment(run_root, source_fingerprint, contract)
        # Optional evidence keeps its signed reference but grants no required target lineage.
        required.pop(JOB_ID, None)
    return contract, required


def _read(run_root, identity, *, byte_limit=16 * 1024 * 1024):
    if byte_limit not in {16 * 1024 * 1024, 32 * 1024 * 1024}:
        raise ValueError("unsupported environment reader byte limit")
    path = safe_path(run_root, identity["path"])
    size = path.stat().st_size
    if not path.is_file() or size > byte_limit:
        raise ValueError("environment artifact is missing or exceeds its bound")
    data = path.read_bytes()
    if (len(data) != size or identity.get("size_bytes", size) != size
            or hashlib.sha256(data).hexdigest() != identity["sha256"]):
        raise ValueError("environment artifact identity mismatch")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("environment artifact must be an object")
    return value


def validate_environment(value):
    keys = {"schema", "source_fingerprint", "catalog_handoff_sha256", "rules", "availability",
            "coverage", "declarations", "gaps", "bounds"}
    if (set(value) != keys or value["schema"] != SCHEMA or value["rules"] != RULES
            or value["availability"] not in {"AVAILABLE", "UNAVAILABLE"}
            or value["coverage"] not in {"complete", "partial", "not_applicable"}
            or not isinstance(value["source_fingerprint"], str) or not value["source_fingerprint"]
            or not re.fullmatch(r"[a-f0-9]{64}", str(value["catalog_handoff_sha256"]))
            or not isinstance(value["declarations"], list) or not isinstance(value["gaps"], list)
            or len(value["declarations"]) > 4096 or not isinstance(value["bounds"], dict)
            or any(not isinstance(gap, str) or not gap for gap in value["gaps"])
            or value["coverage"] == "complete" and value["gaps"]):
        raise ValueError("invalid bounded environment schema")
    bounds = value["bounds"]
    settings_keys = set(asdict(BuildEnvironmentSettings()))
    if set(bounds) != settings_keys | {"inspected_scripts", "inventory_scope"}:
        raise ValueError("invalid environment coverage bounds")
    settings = parse_bounded_settings({key: bounds[key] for key in settings_keys}, BuildEnvironmentSettings)
    if (type(bounds["inspected_scripts"]) is not int
            or not 0 <= bounds["inspected_scripts"] <= settings.max_scripts
            or bounds["inventory_scope"] != "accepted inventory only; no whole-target absence claim"
            or len(value["declarations"]) > settings.max_assignments
            or value["coverage"] == "partial" and not value["gaps"]
            or value["availability"] == "UNAVAILABLE" and value["coverage"] != "partial"
            or value["coverage"] == "not_applicable" and (
                value["availability"] != "AVAILABLE" or value["declarations"] or value["gaps"]
                or bounds["inspected_scripts"])):
        raise ValueError("environment coverage does not match its bounded outcome")
    for declaration in value["declarations"]:
        if (set(declaration) != {"path", "sha256", "line", "name", "value", "status", "reason"}
                or not re.fullmatch(r"[a-f0-9]{64}", str(declaration["sha256"]))
                or not isinstance(declaration["path"], str)
                or not declaration["path"] or "\\" in declaration["path"] or ":" in declaration["path"]
                or PurePosixPath(declaration["path"]).is_absolute()
                or ".." in PurePosixPath(declaration["path"]).parts
                or PurePosixPath(declaration["path"]).as_posix() != declaration["path"]
                or declaration["status"] not in {"declared", "unknown", "redacted"}
                or type(declaration["line"]) is not int or declaration["line"] < 1
                or not isinstance(declaration["name"], str) or not isinstance(declaration["reason"], str)
                or (declaration["status"] != "declared" and declaration["value"] is not None)
                or (declaration["status"] == "declared" and (
                    not isinstance(declaration["value"], str)
                    or SECRET.search(declaration["name"])
                    or URL_CREDENTIAL.search(declaration["value"])))):
            raise ValueError("invalid bounded environment declaration")
    if value["availability"] == "UNAVAILABLE" and value["declarations"]:
        raise ValueError("unavailable environment cannot carry imported declarations")
    return value


def load_environment(run_root, source_fingerprint, contract):
    if "windows_msvc" in contract and parse_windows_msvc(contract["windows_msvc"]) is None:
        raise ValueError("planning execution profile must be an explicit enabled Windows profile")
    if (set(contract) - {"windows_msvc"} != {"schema", "workflow", "expected_producer", "mode", "reference", "reason"}
            or contract["schema"] != "appsec-review/build-environment-availability/1"
            or contract["mode"] not in {"DISABLED", "NOT_RUN", "OPTIONAL_PRIOR", "EXPECTED_CURRENT"}
            or not isinstance(contract["workflow"], str) or not contract["workflow"]
            or not isinstance(contract["reason"], str) or not contract["reason"]
            or (contract["mode"] == "EXPECTED_CURRENT" and contract["expected_producer"] != JOB_ID)
            or (contract["mode"] != "EXPECTED_CURRENT" and contract["expected_producer"] is not None)
            or (contract["mode"] in {"NOT_RUN", "OPTIONAL_PRIOR"} and contract["workflow"] in WORKFLOWS)):
        raise ValueError("invalid authoritative environment launch contract")
    mode = contract["mode"]
    base = {**contract, "availability": "ABSENT" if mode == "NOT_RUN" else mode,
            "artifact": None, "evidence": None}
    if mode in {"DISABLED", "NOT_RUN"}:
        return base
    run_path = Path(run_root)
    accepted = accepted_handoff(run_path, JOB_ID)
    if accepted is None:
        raise ValueError("accepted build environment output is unavailable")
    if contract["reference"] is not None and accepted.sha256 != contract["reference"]:
        raise ValueError("environment reference is not the accepted producer")
    handoff = accepted.handoff
    resolved_files = resolve_artifact_inputs(run_path, BUILD_ENVIRONMENT)
    selected_file = next(
        (item for item in resolved_files if item.path.name == "build-environment.json"),
        resolved_files[0] if resolved_files else None,
    )
    if selected_file is not None:
        rel_path = selected_file.path.relative_to(run_path.resolve()).as_posix() if selected_file.path.is_relative_to(run_path.resolve()) else selected_file.path.relative_to(run_path).as_posix()
        identity = {
            "path": rel_path,
            "sha256": file_sha256(selected_file.path),
            "size_bytes": selected_file.path.stat().st_size,
        }
    else:
        identity = handoff["outputs"]["environment_analysis.publish_handoff"]["artifact"]
    value = validate_environment(_read(run_path, identity))
    if handoff.get("source_fingerprint") not in {None, "", "none", value["source_fingerprint"]}:
        raise ValueError("environment handoff and artifact source differ")
    if "upstream_handoff_sha256" in handoff and handoff["upstream_handoff_sha256"].get("job_target_catalog") != value["catalog_handoff_sha256"]:
        raise ValueError("environment catalog reference differs from accepted producer inputs")
    if mode == "EXPECTED_CURRENT":
        catalog = accepted_handoff(run_path, "job_target_catalog")
        if catalog is None or catalog.sha256 != value["catalog_handoff_sha256"]:
            raise ValueError("expected environment producer does not consume the current catalog")
    if value["source_fingerprint"] != source_fingerprint:
        if mode != "OPTIONAL_PRIOR":
            raise ValueError("expected current environment producer has the wrong source")
        return {**base, "availability": "UNAVAILABLE", "reason": "STALE optional prior source"}
    return {**base, "availability": value["availability"], "artifact": identity,
            "reason": "accepted " + value["coverage"] + " static environment",
            "evidence": value}


def analyze_environment(catalog, read_document, settings, *, clock=time.monotonic):
    started = clock()
    inventory = {item["path"]: item for item in catalog["files"]}
    selected = sorted(path for path in inventory
                      if PurePosixPath(path).suffix.lower() in SUPPORTED
                      and re.search(r"(?i)(?:env|setup|setvars|bootstrap)", PurePosixPath(path).stem))
    gaps = ["PowerShell environment scripts are not supported"] if any(
        PurePosixPath(path).suffix.lower() == ".ps1" for path in inventory) else []
    if len(selected) > settings.max_scripts:
        gaps.append("script_count_exhausted")
    pending = [(path, 0) for path in selected[:settings.max_scripts]]
    scheduled = {path for path, _ in pending}
    seen, tainted, declarations = set(), set(), []

    def taint(target):
        if target in tainted:
            return
        tainted.add(target)
        if target in seen:
            gaps.append(f"{target}: unresolved_script_context_or_condition")
            for declaration in declarations:
                if declaration["path"] == target and declaration["status"] != "redacted":
                    declaration.update(value=None, status="unknown", reason="unresolved_script_context_or_value")

    while pending:
        if clock() - started >= settings.deadline_seconds:
            gaps.append("internal_environment_deadline")
            break
        path, depth = pending.pop(0)
        seen.add(path)
        item = inventory[path]
        if item.get("size_bytes", 0) > settings.max_script_bytes:
            gaps.append(f"{path}: script_byte_bound")
            continue
        payload = read_document(item, settings.max_script_bytes)
        if not isinstance(payload, bytes) or len(payload) > settings.max_script_bytes:
            raise ValueError("environment reader exceeded its byte contract")
        if hashlib.sha256(payload).hexdigest() != item["sha256"]:
            raise ValueError("accepted environment source bytes changed")
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            gaps.append(f"{path}: unsupported_script_encoding")
            continue
        batch = PurePosixPath(path).suffix.lower() in {".bat", ".cmd"}
        source_command = r"(?i:@?call)" if batch else r"(?:source|\.)"
        lines = text.splitlines()
        continuation_marker = "^" if batch else "\\"
        # Relative sourcing and $0 depend on invocation context, not the defining file's location.
        uncertain = path in tainted or any(line.endswith(continuation_marker) for line in lines) or bool(re.search(
            r"(?im)^\s*@?(?:if\b|for\b|while\b|until\b|case\b|function\b|"
            r"[A-Za-z_][A-Za-z0-9_]*\s*\(\)|(?:source|\.)\s|call\s|"
            r"(?:cd|pushd|popd|eval|exec|setlocal|endlocal|goto|exit|return)\b)|[$`%;&|<>]", text))
        if uncertain:
            gaps.append(f"{path}: unresolved_script_context_or_condition")
        continued = False
        for line_number, line in enumerate(lines, 1):
            if clock() - started >= settings.deadline_seconds:
                gaps.append("internal_environment_deadline")
                pending.clear()
                break
            was_continued, continued = continued, line.endswith(continuation_marker)
            if was_continued:
                gaps.append(f"{path}: unsupported_script_statement")
                continue
            source = re.fullmatch(rf"\s*{source_command}\s+([A-Za-z0-9_./-]+)\s*", line)
            if source:
                target = source[1]
                if (target in inventory and PurePosixPath(target).suffix.lower() in SUPPORTED
                        and ".." not in PurePosixPath(target).parts):
                    # Propagating uncertainty to admitted scripts consumes no read or depth budget.
                    if target in scheduled:
                        taint(target)
                    elif depth >= settings.max_depth or len(scheduled) >= settings.max_scripts:
                        gaps.append(f"{path}: source_depth_or_script_bound")
                    else:
                        scheduled.add(target)
                        taint(target)
                        pending.append((target, depth + 1))
                else:
                    gaps.append(f"{path}: unresolved_sourcing")
            match = _assignment(line, batch=batch)
            if not match:
                if line.strip() and not line.lstrip().startswith(("#", "::", "REM ", "rem ")) and not source:
                    gaps.append(f"{path}: unsupported_script_statement")
                continue
            if len(declarations) >= settings.max_assignments:
                gaps.append("assignment_count_exhausted")
                pending.clear()
                break
            name, raw = match.group(1, 2)
            sensitive = bool(SECRET.search(name) or URL_CREDENTIAL.search(raw))
            literal = bool(re.fullmatch(r"[A-Za-z0-9_./:,+-]*", raw))
            if len(raw.encode()) > 2048:
                literal = False
                gaps.append(f"{path}: declaration_value_byte_bound")
            known = literal and not uncertain and not sensitive
            if not literal and not sensitive:
                gaps.append(f"{path}: unresolved_declaration_value")
            declarations.append({
                "path": path, "sha256": item["sha256"], "line": line_number,
                "name": "[REDACTED]" if sensitive else name,
                "value": raw if known else None,
                "status": "redacted" if sensitive else "declared" if known else "unknown",
                "reason": "secret_or_credential_url" if sensitive else
                          "static_literal_advisory_only" if known else "unresolved_script_context_or_value",
            })
    gaps = sorted(set(gaps))
    return validate_environment({
        "schema": SCHEMA, "source_fingerprint": catalog["source_fingerprint"],
        "catalog_handoff_sha256": catalog["catalog_handoff_sha256"], "rules": RULES,
        "availability": "AVAILABLE" if seen or not gaps else "UNAVAILABLE",
        "coverage": "partial" if gaps else "complete" if seen else "not_applicable",
        "declarations": declarations, "gaps": gaps,
        "bounds": {**asdict(settings), "inspected_scripts": len(seen),
                   "inventory_scope": "accepted inventory only; no whole-target absence claim"},
    })


def build_job(*, before_reading=None):
    """The job. ``before_reading`` is a test seam: a callable run once after the accepted catalog is
    loaded and before any script is read, so a test can change the target under the accepted inventory
    (the external condition the bytes-changed and missing-script failures guard against)."""
    def validate_config(context, _result):
        if (tuple(context.config.steps) != ("environment_analysis",)
                or tuple(context.config.step("environment_analysis").tasks) != (
                    "analyze_scripts", "publish_handoff")):
            raise ValueError("environment job topology does not match configuration")
        parse_bounded_settings(context.config.settings, BuildEnvironmentSettings)

    def analyze(unit):
        catalog = load_accepted_catalog(unit.job.run_root)
        if catalog["source_fingerprint"] != unit.job.source_fingerprint:
            raise BuildEnvironmentAnalysisFailed("environment catalog source mismatch")
        settings = parse_bounded_settings(unit.job.config.settings, BuildEnvironmentSettings)
        if unit.job.target_root is None:
            raise BuildEnvironmentAnalysisFailed("environment source custody is missing")
        selected = sum(1 for item in catalog["files"] if PurePosixPath(item["path"]).suffix.lower() in SUPPORTED
                       and re.search(r"(?i)(?:env|setup|setvars|bootstrap)", PurePosixPath(item["path"]).stem))
        unit.job.events.write("BUILD_ENVIRONMENT_ANALYSIS_STARTED", unit_id=unit.unit_id,
                              inventory_files=len(catalog["files"]), selected_scripts=selected,
                              max_scripts=settings.max_scripts)
        if before_reading is not None:
            before_reading(unit)

        def read_document(item, bound):
            path = safe_path(unit.job.target_root, item["path"])
            if not path.is_file():
                raise BuildEnvironmentAnalysisFailed(f"accepted environment script is missing: {item['path']}")
            with path.open("rb") as stream:
                return stream.read(bound + 1)

        try:
            value = analyze_environment(catalog, read_document, settings)
        except ValueError as error:
            # The analysis found the accepted inventory disagreeing with the target (bytes changed, the
            # reader broke its contract): the attempt fails with the job's own failure class.
            raise BuildEnvironmentAnalysisFailed(str(error)) from error
        unit.job.events.write("BUILD_ENVIRONMENT_ANALYZED", unit_id=unit.unit_id,
                              availability=value["availability"], coverage=value["coverage"],
                              inspected_scripts=value["bounds"]["inspected_scripts"],
                              declaration_count=len(value["declarations"]), gap_count=len(value["gaps"]))
        # The analysis is the publish unit's payload; its bounded gap strings are the artifact's own
        # format and become producer-gap/1 records only in the published unit result.
        return {"schema": SCHEMA, "environment": value}

    def publish(unit):
        value = validate_environment(unit.output("environment_analysis.analyze_scripts")["environment"])
        payload = canonical_json(value)
        if len(payload) > 16 * 1024 * 1024:
            raise BuildEnvironmentAnalysisFailed("environment publication exceeds its accepted reader bound")
        path = unit.job.write_bytes(BUILD_ENVIRONMENT, "build-environment.json", payload)
        data = path.read_bytes()
        identity = {"path": path.relative_to(unit.job.run_root).as_posix(),
                    "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}
        gaps = gap_records(value["gaps"], unit.unit_id)
        unit.job.events.write("BUILD_ENVIRONMENT_PUBLISHED", unit_id=unit.unit_id, availability=value["availability"],
                              coverage=value["coverage"], gap_count=len(gaps), artifact=identity)
        return {"schema": SCHEMA, "artifact": identity, "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    units = (Unit("environment_analysis.analyze_scripts", analyze),
             Unit("environment_analysis.publish_handoff", publish,
                  ("environment_analysis.analyze_scripts",)))
    return Job(JOB_ID, "build_environment_analysis", UnitExecutor(units).execute,
               produces=PRODUCES, consumes=CONSUMES,
               dispatch=DispatchClass.REVIEW_GRAPH, target_access=TargetAccess.CHECKOUT,
               always_execute=False, propagate_handoff=True, stop_on_fault=True,
               input_validators=(validate_config,), schema_identity=SCHEMA,
               units=units, strict_gaps=True)
