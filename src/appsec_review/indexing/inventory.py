"""Dataset inventory and publication-completeness audit for one review run.

The inventory is derived from four independent observations of a run: the job registry and
resolved configuration (what could run), dataset declarations (what each job promises), accepted
handoffs and index manifests (what was formally published), and the run-owned ``data/`` tree (what
is actually on disk). The audit compares them. Missing, skipped or failed outputs become scoped
``unavailable`` rows; an output nobody declared is a violation, never a silent success.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any

from appsec_review.interchange import HANDOFF_SCHEMA
from appsec_review.indexing.store import AcceptedHandoff, digest, shard_key, shard_summary
from appsec_review.runtime.datasets import (
    METADATA_ROUTE, RUNTIME_SHARED_NAMESPACES, DatasetDeclaration, read_dataset_contract,
)
from appsec_review.storage import canonical_json, file_sha256
from appsec_review.storage.shared import audit_file
from appsec_review.storage.validation import validation_scope, verified_digest


ROW_SCHEMA = "appsec-review/dataset-inventory-row/1"
INVENTORY_SCHEMA = "appsec-review/dataset-inventory/1"
AUDIT_SCHEMA = "appsec-review/dataset-audit/1"
RUNTIME = "runtime"
_STATE_ORDER = {"complete": 0, "partial": 1, "stale": 2, "unavailable": 3}
_OK_STATUSES = {"SUCCEEDED", "PARTIAL", "COMPLETED_WITH_GAPS"}
_TRUNCATION = re.compile(r"(?i)truncat|bound reached|limit reached|over bound|exceed")


def compile_glob(pattern: str) -> re.Pattern[str]:
    """Translate a run-relative glob: ``*`` stays inside one segment, ``**`` crosses segments."""
    parts: list[str] = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("**", index):
            parts.append(".*")
            index += 2
        elif pattern[index] == "*":
            parts.append("[^/]*")
            index += 1
        else:
            parts.append(re.escape(pattern[index]))
            index += 1
    return re.compile("".join(parts))


@dataclass(frozen=True, slots=True)
class Claim:
    """One dataset that may own run-owned files."""

    job_id: str
    step: str
    output_kind: str
    declaration: DatasetDeclaration

    @property
    def key(self) -> tuple[str, str, str]:
        return self.job_id, self.step, self.output_kind


def _runtime_declaration(output_kind: str, step: str, family: str, schema: str, description: str,
                         patterns: tuple[str, ...], reason: str, *, sensitivity: str = "internal",
                         disposition: str = "artifact_only") -> DatasetDeclaration:
    return DatasetDeclaration(output_kind, step, family, schema, sensitivity, disposition, description,
                              artifacts=patterns, query_route=METADATA_ROUTE, reason=reason)


def runtime_claims(job_steps: Mapping[str, Sequence[str]], *,
                   shared_namespaces: Sequence[str] = ()) -> list[Claim]:
    """Datasets written by the job runtime itself for every configured job and step."""
    claims: list[Claim] = []
    for job_id, steps in sorted(job_steps.items()):
        base = f"data/jobs/{job_id}"
        if shared_namespaces:
            claims.append(Claim(job_id, "lifecycle", "shared_publication_receipts", _runtime_declaration(
                "shared_publication_receipts", "lifecycle", "execution_receipts",
                "appsec-review/shared-receipt/1", "Pinned immutable publication and consumption receipts.",
                tuple(f"{base}/attempts/*/shared/{name}/*.json" for name in shared_namespaces),
                "provenance is not accepted evidence", sensitivity="sensitive", disposition="protected")))
        claims.append(Claim(job_id, "lifecycle", "attempt_receipts", _runtime_declaration(
            "attempt_receipts", "lifecycle", "execution_receipts", HANDOFF_SCHEMA,
            "Attempt claims, status, results, handoffs, publication commit markers, event logs and "
            "the attempt's pinned retrieval input manifest.",
            (f"{base}/latest.json", f"{base}/attempts/*/claim.json", f"{base}/attempts/*/status.json",
             f"{base}/attempts/*/result.json", f"{base}/attempts/*/handoff.json", f"{base}/attempts/*/logs/**",
             f"{base}/attempts/*/outcomes.json", f"{base}/attempts/*/failure.lock",
             f"{base}/attempts/*/published.json",
             f"{base}/attempts/*/failure-finalized.json",
             f"{base}/attempts/*/rejected-handoff.json", f"{base}/attempts/*/rejected-outcomes.json",
             # Written by the runner (materialize_attempt_input_manifest) when an attempt inherits
             # more than one upstream index lineage; it merges manifests and adds no shards.
             f"{base}/attempts/*/inputs/retrieval-manifest.json",
             # Development-profile input-override snapshots (Job.resolve_development_inputs).
             f"{base}/attempts/*/inputs/development/*"),
            "unit results may embed exact recipes, host paths and unredacted records; only status, counts "
            "and hashes are published", sensitivity="sensitive", disposition="protected")))
        if job_id == "job_code_graph_index":
            claims.append(Claim(job_id, "lifecycle", "superseded_code_graph_attempt_shards", _runtime_declaration(
                "superseded_code_graph_attempt_shards", "lifecycle", "execution_receipts",
                "appsec-review/index-shard/1",
                "Superseded attempt-scoped code-graph SQLite shards outside the canonical data/indices tree.",
                ("data/code-graph/attempts/*/scopes/*/indices/*/*.sqlite",),
                "attempt-scoped code-graph shards were superseded by canonical data/indices publication and are "
                "excluded from accepted retrieval", sensitivity="sensitive", disposition="protected")))
        for step in steps:
            root = f"{base}/attempts/*/steps/{step}"
            extra_step_receipts = (
                (f"{root}/tasks/projects/*-infer-stderr.bin",)
                if (job_id, step) == ("job_cpp_compiled_analysis", "infer")
                else ()
            )
            claims.append(Claim(job_id, step, "step_receipts", _runtime_declaration(
                "step_receipts", step, "execution_receipts", "appsec-review/unit-execution/2",
                "Per-task status, result receipts, reuse checkpoints and task event logs of one configured step.",
                (f"{root}/lifecycle.json", f"{root}/lifecycle.lock", f"{root}/tasks/*/status.json",
                 f"{root}/tasks/*/result.json", f"{root}/tasks/*/checkpoint.json",
                 f"{root}/tasks/*/traceback.txt", f"{root}/tasks/*/logs/**", *extra_step_receipts),
                "unit results may embed exact recipes, host paths and unredacted records; only status, counts "
                "and hashes are published", sensitivity="sensitive", disposition="protected")))
            if (job_id, step) == ("job_dependency_intelligence", "scorecards"):
                claims.append(Claim(job_id, step, "scorecard_http_cache", _runtime_declaration(
                    "scorecard_http_cache", step, "execution_receipts", "appsec-review/http-cache/1",
                    "Bounded per-attempt OpenSSF Scorecard HTTP response cache blobs, metadata entries and locks.",
                    (f"{root}/tasks/fetch/scorecard-cache/blobs/*.json",
                     f"{root}/tasks/fetch/scorecard-cache/entries/*.json",
                     f"{root}/tasks/fetch/scorecard-cache/locks/*.lock"),
                    "raw upstream HTTP cache entries and lockfiles are operational fetch state; only validated "
                    "dependency records are indexed", sensitivity="sensitive", disposition="protected")))
            if (job_id, step) == ("job_artifact_security_analysis", "analyze"):
                claims.append(Claim(job_id, step, "cve_bin_tool_staged_databases", _runtime_declaration(
                    "cve_bin_tool_staged_databases", step, "execution_receipts",
                    "appsec-review/container-execution/1",
                    "Per-invocation cve-bin-tool version_map.db copies staged with refreshed SQLite TTL metadata.",
                    (f"{root}/tasks/cve_bin_tool/cve-bin-tool-databases/*/*/version_map.db",),
                    "staged offline vulnerability database copies are operational container state; only validated "
                    "artifact observations are indexed", sensitivity="sensitive", disposition="protected")))
    run_level = (
        ("recovery_records", "execution_receipts", "application/json",
         "Implementation bindings, release snapshots, worker registration, repair admission and parent re-execution plans.",
         ("data/recovery/current.json", "data/recovery/admission.lock", "data/recovery/successor.json",
          "data/recovery/releases/*.json", "data/recovery/workers/*.json",
          "data/recovery/dispatches/*.json", "data/recovery/repairs/*.json",
          "data/recovery/reexecutions/*.json"),
         "operational recovery state may include host paths and deployment inputs; ownership does not "
         "establish successful execution or authorize reuse", "sensitive", "protected"),
        ("shared_immutable_artifacts", "execution_receipts", "appsec-review/shared-receipt/1",
         "Exact-byte objects and immutable computation-to-producer receipt references.",
         ("data/shared/objects/*", "data/shared/requests/*/*/*.json", "data/shared/named/*/*.json"),
         "untrusted shared outputs; receipts prove provenance, not publication acceptance", "sensitive",
         "protected"),
        ("run_configuration", "configuration", "appsec-review/run-configuration/2",
         "Run-bound source and resolved configuration.", ("data/configuration/**",),
         "configuration is hash-pinned per run; enabled lanes are visible as inventory rows", "internal",
         "artifact_only"),
        ("run_telemetry", "execution_receipts", "appsec-review/telemetry-event/1",
         "Run-wide structured log, metrics, locks and orchestration receipts.",
         ("data/logs/**", "data/telemetry/**", "data/orchestration/**",
          "data/resume.lock", "data/publication.lock",
          "data/indices/*.sqlite.lock", "data/indices/**/*.sqlite.lock"),
         "operational telemetry, not review evidence; durations and statuses are inventory metadata", "internal",
         "artifact_only"),
        ("model_guidance", "configuration", "appsec-review/guidance-bundle/1",
         "Hash-pinned model guidance bundles used by inference steps.", ("data/guidance/**",),
         "prompt and guidance text must never enter retrieval; only bundle hashes are published", "sensitive",
         "protected"),
        ("model_recordings", "execution_receipts", "appsec-review/model-recording/2",
         "Versioned model requests, results and error envelopes; legacy v1 successes remain readable.",
         ("data/inference-recordings/**",),
         "prompt and response text must never enter retrieval; the files exist only while recording is on",
         "sensitive", "protected"),
        ("model_executions", "execution_receipts", "appsec-review/model-execution-receipt/1",
         "Immutable hash-only model dispatch, failure, usage and retry receipts.",
         ("data/inference-executions/**",),
         "execution accounting is audit evidence, not target evidence or model guidance",
         "internal", "artifact_only"),
        ("operator_inputs", "configuration", "application/json",
         "Operator-supplied run-owned input fixtures.", ("data/inputs/**",),
         "unvalidated operator-supplied material; consumers index only validated facts", "sensitive", "protected"),
        ("operator_evaluations", "execution_receipts", "application/json",
         "Post-epoch operator efficacy, model-comparison and smoke verification reports.",
         ("data/efficacy/**", "data/verification/**"),
         "post-run operator evaluation and benchmark reports must never enter worker retrieval or review evidence",
         "sensitive", "protected"),
        ("index_manifests", "inventory", "appsec-review/index-manifest/1",
         "Accepted-index pointer and every published index manifest.",
         ("data/indices/accepted.json", "data/indices/manifests/**"),
         "manifests are the authority boundary, read through the accepted pointer rather than indexed",
         "internal", "artifact_only"),
    )
    for kind, family, schema, description, patterns, reason, sensitivity, disposition in run_level:
        claims.append(Claim(RUNTIME, "run", kind, _runtime_declaration(
            kind, "run", family, schema, description, patterns, reason, sensitivity=sensitivity,
            disposition=disposition)))
    return claims


@dataclass(slots=True)
class FileGroup:
    count: int = 0
    size_bytes: int = 0
    listing: Any = field(default_factory=hashlib.sha256)
    samples: list[str] = field(default_factory=list)

    def add(self, relative: str, size: int) -> None:
        self.count += 1
        self.size_bytes += size
        self.listing.update(f"{relative}\0{size}\n".encode())
        if len(self.samples) < 5:
            self.samples.append(relative)

    def as_dict(self) -> dict[str, Any]:
        return {"file_count": self.count, "size_bytes": self.size_bytes,
                "listing_sha256": self.listing.hexdigest() if self.count else None}


@dataclass(slots=True)
class RunTree:
    groups: dict[tuple[str, str, str], FileGroup]
    shard_files: dict[str, int]
    unaccounted: list[str]
    unaccounted_count: int
    file_count: int
    truncated: bool
    scan_errors: list[str]
    ownership: dict[tuple[str, str, str, str], FileGroup] = field(default_factory=dict)
    attempts: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    claim_errors: list[str] = field(default_factory=list)


class FileClaims:
    """Match run-relative paths to the dataset that owns them; runtime receipts win over jobs."""

    def __init__(self, claims: Iterable[Claim]):
        self.claims = tuple(claims)
        self.files: list[tuple[re.Pattern[str], Claim]] = []
        self.trees: list[tuple[re.Pattern[str], Claim]] = []
        for claim in self.claims:
            for pattern in claim.declaration.artifacts:
                if pattern.endswith("/**"):
                    self.trees.append((compile_glob(pattern[:-3]), claim))
                    self.files.append((compile_glob(pattern), claim))
                else:
                    self.files.append((compile_glob(pattern), claim))

    def tree(self, directory: str) -> Claim | None:
        return next((claim for pattern, claim in self.trees if pattern.fullmatch(directory)), None)

    def file(self, path: str) -> Claim | None:
        return next((claim for pattern, claim in self.files if pattern.fullmatch(path)), None)


def scan_run_tree(run_root: Path, claims: FileClaims, *, max_files: int, sample_limit: int = 50,
                  run_id: str | None = None, target_snapshot: str | None = None) -> RunTree:
    """Enumerate the run-owned ``data/`` tree in deterministic order without reading file content."""
    groups: dict[tuple[str, str, str], FileGroup] = {}
    shard_files: dict[str, int] = {}
    unaccounted: list[str] = []
    scan_errors: list[str] = []
    claim_errors: list[str] = []
    ownership: dict[tuple[str, str, str, str], FileGroup] = {}
    attempts: dict[tuple[str, str], dict[str, Any]] = {}
    known_jobs = {claim.job_id for claim in claims.claims} - {RUNTIME}
    state = {"files": 0, "unaccounted": 0, "truncated": False}
    root = Path(run_root)

    def attempt_contract(directory: Path, relative: str, job_id: str, attempt_id: str) -> FileClaims:
        reference = f"{relative}/claim.json"
        provenance: dict[str, Any] = {
            "attempt_id": attempt_id, "dagster_run_id": None, "claim": None,
            "contract_basis": "current_declarations_legacy_attempt", "dataset_contract_sha256": None,
        }
        attempts[(job_id, attempt_id)] = provenance
        path = directory / "claim.json"
        if not path.exists() and not path.is_symlink():
            provenance["contract_basis"] = "current_declarations_missing_claim"
            return claims
        try:
            if path.is_symlink():
                raise ValueError("attempt claim must not be a symlink")
            raw = path.read_bytes()
            claim = json.loads(raw)
            if not isinstance(claim, dict) or claim.get("job_id") != job_id \
                    or claim.get("attempt_id") != attempt_id or claim.get("attempt_path") != relative \
                    or (run_id is not None and claim.get("run_id") != run_id):
                raise ValueError("attempt claim identity differs from its run/job/attempt path")
            if target_snapshot is not None and claim.get("source_fingerprint") not in {target_snapshot, "none", None}:
                raise ValueError("attempt claim target snapshot differs from the run")
            orchestration = claim.get("orchestration", {})
            if not isinstance(orchestration, dict) or not all(
                    isinstance(key, str) and isinstance(value, str) for key, value in orchestration.items()):
                raise ValueError("invalid attempt orchestration correlation")
            provenance["claim"] = {"path": reference, "sha256": hashlib.sha256(raw).hexdigest()}
            if orchestration.get("system") == "dagster":
                provenance["dagster_run_id"] = orchestration.get("run_id")
            if "dataset_contract" not in claim:
                return claims
            document = claim["dataset_contract"]
            if not isinstance(document, dict):
                raise ValueError("invalid attempt dataset contract")
            steps, declarations = read_dataset_contract(document, job_id)
            provenance.update(contract_basis="pinned_attempt_contract",
                              dataset_contract_sha256=document["sha256"])
            return FileClaims([*runtime_claims({job_id: steps},
                               shared_namespaces=document.get("shared_namespaces", ())),
                               *(Claim(job_id, item.step, item.output_kind, item) for item in declarations)])
        except (OSError, ValueError, TypeError) as exc:
            claim_errors.append(f"{reference}: {type(exc).__name__}: {exc}")
            provenance["contract_basis"] = "invalid_attempt_claim"
            return FileClaims(())

    def visit(directory: Path, relative: str, owner: Claim | None, matcher: FileClaims,
              attempt_id: str = "") -> None:
        match = re.fullmatch(r"data/jobs/([^/]+)/attempts/([^/]+)", relative)
        if match and match[1] in known_jobs:
            attempt_id = match[2]
            matcher = attempt_contract(directory, relative, match[1], attempt_id)
            owner = None
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as exc:
            scan_errors.append(f"{relative}: {type(exc).__name__}")
            return
        for entry in entries:
            if state["truncated"]:
                return
            path = f"{relative}/{entry.name}"
            from appsec_review.runtime.scope import supplied_run_path
            if supplied_run_path(path):
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError as exc:
                scan_errors.append(f"{path}: {type(exc).__name__}")
                continue
            if is_dir:
                visit(Path(entry.path), path, owner or matcher.tree(path), matcher, attempt_id)
                continue
            state["files"] += 1
            if state["files"] > max_files:
                state["truncated"] = True
                return
            try:
                size = entry.stat(follow_symlinks=False).st_size
            except OSError as exc:
                scan_errors.append(f"{path}: {type(exc).__name__}")
                continue
            claim = owner or matcher.file(path)
            if path.startswith("data/shared/") or re.fullmatch(
                    r"data/jobs/[^/]+/attempts/[^/]+/shared/.*", path):
                try:
                    audit_file(root, path)
                except (OSError, ValueError, KeyError, TypeError) as exc:
                    scan_errors.append(f"{path}: invalid shared provenance: {exc}")
            if claim is not None:
                groups.setdefault(claim.key, FileGroup()).add(path, size)
                ownership.setdefault((*claim.key, attempt_id), FileGroup()).add(path, size)
            elif path.startswith("data/indices/"):
                shard_files[path] = size
            else:
                state["unaccounted"] += 1
                if len(unaccounted) < sample_limit:
                    unaccounted.append(path)

    data = root / "data"
    if data.is_dir():
        visit(data, "data", None, claims)
    else:
        scan_errors.append("data: missing_run_data_directory")
    return RunTree(groups, shard_files, unaccounted, state["unaccounted"], min(state["files"], max_files),
                   bool(state["truncated"]), scan_errors, ownership, attempts, claim_errors)


def dataset_id(run_id: str, job_id: str, step: str, scope: str, output_kind: str) -> str:
    return "ds:" + digest({"run": run_id, "job": job_id, "step": step, "scope": scope, "kind": output_kind})


def _status_class(job_ran: bool, statuses: Sequence[str]) -> tuple[str, str]:
    if not job_ran:
        return "not_run", "job has no accepted handoff in this run (disabled or outside the executed graph)"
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
    return "not_emitted", "producing step completed without emitting this optional output"


def _shard_coverage(summary: Mapping[str, Any], shard: Mapping[str, Any]) -> dict[str, Any]:
    rows = summary["coverage"]
    state = max((row["status"] for row in rows), key=lambda value: _STATE_ORDER.get(value, 1), default=None)
    gaps = [str(row["gap"])[:300] for row in rows if row["gap"] and row["status"] != "complete"]
    gaps.extend(str(gap)[:300] for gap in shard.get("gaps", ()))
    gaps = list(dict.fromkeys(gaps))
    if state is None:
        state, reason = "partial", "shard publishes no coverage row"
    elif state == "complete" and gaps:
        state, reason = "partial", gaps[0]
    else:
        reason = gaps[0] if gaps and state != "complete" else None
    return {"state": state, "reason": reason, "gaps": gaps[:10], "gap_count": len(gaps),
            "truncation_count": sum(1 for gap in gaps if _TRUNCATION.search(gap)),
            "areas": {name: sum(1 for row in rows if row["status"] == name) for name in _STATE_ORDER}}


def _producer(handoff: AcceptedHandoff | None) -> dict[str, Any]:
    if handoff is None:
        return {"attempt_id": None, "handoff_sha256": None}
    value = handoff.handoff
    return {"attempt_id": value.get("attempt_id"), "handoff_sha256": handoff.sha256,
            "completion_status": value.get("completion_status"),
            "implementation_identity": value.get("implementation_identity"),
            "schema_identity": value.get("schema_identity"),
            "job_config_sha256": value.get("job_config_sha256")}


@dataclass(slots=True)
class InventoryInputs:
    run_root: Path
    run_id: str
    target_snapshot: str
    job_steps: Mapping[str, Sequence[str]]
    declarations: Mapping[str, Sequence[DatasetDeclaration]]
    consumes: Mapping[str, Sequence[str]]
    handoffs: Mapping[str, AcceptedHandoff | None]
    unit_statuses: Mapping[str, Mapping[str, str]]
    shards: Sequence[Mapping[str, Any]]
    restored_shards: Sequence[Mapping[str, Any]] = ()
    shard_conflicts: Sequence[str] = ()
    max_files: int = 500_000
    file_job_steps: Mapping[str, Sequence[str]] | None = None
    file_declarations: Mapping[str, Sequence[DatasetDeclaration]] | None = None
    managed_publications: bool = False


def admitted_run_tree(inputs: InventoryInputs, claims: FileClaims) -> RunTree:
    from appsec_review.storage.admission import consume_admission
    from appsec_review.storage.validation import validation_scope
    groups, ownership, attempts, shards = {}, {}, {}, {}
    unaccounted, visited = [], set()
    with validation_scope(inputs.run_root):
        for job_id, accepted in sorted(inputs.handoffs.items()):
            if accepted is None:
                continue
            handoff = accepted.handoff
            if not consume_admission(inputs.run_root, handoff):
                raise ValueError(f"{job_id} requires strict re-admission before managed inventory")
            attempt_id = str(handoff["attempt_id"])
            attempts[(job_id, attempt_id)] = {"contract_basis": "authenticated_publication",
                                              "validation_record": handoff["validation_record"]}
            for artifact in handoff["artifacts"]:
                path, size = artifact["path"], artifact["size_bytes"]
                if path in visited:
                    continue
                visited.add(path)
                claim = claims.file(path)
                if claim is not None:
                    groups.setdefault(claim.key, FileGroup()).add(path, size)
                    ownership.setdefault((*claim.key, attempt_id), FileGroup()).add(path, size)
                elif path.startswith("data/indices/"):
                    shards[path] = size
                else:
                    unaccounted.append(path)
    return RunTree(groups, shards, unaccounted[:50], len(unaccounted), len(visited), False, [],
                   ownership, attempts, [])


def _owasp_read(run_root: Path, reference: Mapping[str, Any]) -> Mapping[str, Any]:
    from appsec_review.runtime.inputs import observe_output
    from appsec_review.storage.shared import consume_named, safe_path
    path = safe_path(run_root, reference["path"])
    if file_sha256(path) != reference["sha256"]:
        raise ValueError("accepted OWASP publication bytes changed")
    observe_output(run_root, "job_owasp_control_assessment", "owasp_workbench", reference)
    consume_named(run_root, path, namespace="owasp-shard", expected_sha256=reference["sha256"])
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, Mapping):
        raise ValueError("accepted OWASP publication must be an object")
    return document


def accepted_owasp_publication(run_root: Path, accepted: AcceptedHandoff | None) -> dict[str, Any]:
    """Select the exact admitted manifest, never the workbench's mutable pointer."""
    if accepted is None:
        return {"status": "unavailable", "reason": "the OWASP workbench has no accepted index from an admitted "
                                                 "producer handoff in this run"}
    if (accepted.job_id != "job_owasp_control_assessment"
            or accepted.handoff.get("job_id") != accepted.job_id
            or accepted.handoff.get("run_id") != run_root.name):
        raise ValueError("accepted OWASP handoff belongs to another run or producer")
    manifests = {ref["path"]: ref for ref in accepted.handoff["artifacts"]
                 if str(ref.get("path", "")).startswith("data/indexes/owasp/manifests/")
                 and str(ref["path"]).endswith(".json")}
    if not manifests:
        return {"status": "unavailable", "reason": "the accepted OWASP handoff carries no workbench manifest"}
    if len(manifests) != 1:
        raise ValueError("accepted OWASP handoff carries ambiguous workbench manifests")
    reference = next(iter(manifests.values()))
    manifest = _owasp_read(run_root, reference)
    if (manifest.get("schema") != "appsec-review/owasp-index-manifest/1"
            or manifest.get("run_id") != run_root.name):
        raise ValueError("accepted OWASP publication belongs to another run")
    if manifest.get("assessment_mode", "qualification") not in {"assessment", "qualification"}:
        raise ValueError("accepted OWASP publication has an invalid assessment mode")
    return {"status": "accepted", "manifest_sha256": reference["sha256"], "manifest_path": reference["path"],
            "assessment_mode": manifest.get("assessment_mode", "qualification"),
            "assessment_bounds": manifest.get("assessment_bounds", {}),
            "accepted_upstream_manifest": manifest.get("accepted_upstream_manifest"),
            "shards": list(manifest.get("shards", ()))}


def _owasp_shards(inputs: InventoryInputs) -> tuple[list[Mapping[str, Any]], str | None]:
    accepted = inputs.handoffs.get("job_owasp_control_assessment")
    publication = accepted_owasp_publication(inputs.run_root, accepted)
    if publication["status"] != "accepted":
        return [], None
    assert accepted is not None
    if inputs.run_id != inputs.run_root.name:
        raise ValueError("OWASP inventory belongs to another run")
    snapshot = accepted.handoff.get("target_snapshot") or accepted.handoff.get("source_fingerprint")
    if snapshot != inputs.target_snapshot:
        raise ValueError("accepted OWASP publication target snapshot differs from inventory")
    admitted = {(ref["path"], ref["sha256"]) for ref in accepted.handoff["artifacts"]}
    seen, shards = set(), []
    for member in publication["shards"]:
        if not isinstance(member, Mapping) or (member.get("path"), member.get("sha256")) not in admitted:
            raise ValueError("OWASP member is not bound to the admitted handoff")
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
        if accepted.handoff.get("completion_status") != "SUCCEEDED":
            gaps = [*gaps, "OWASP producer completed with incomplete coverage"]
        shards.append({**member, "record_count": len(records), "gaps": gaps})
    return shards, publication["manifest_sha256"]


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

    file_job_steps = inputs.job_steps if inputs.file_job_steps is None else inputs.file_job_steps
    file_declarations = inputs.declarations if inputs.file_declarations is None else inputs.file_declarations
    claims = runtime_claims(file_job_steps, shared_namespaces=RUNTIME_SHARED_NAMESPACES)
    for job_id, declarations in sorted(file_declarations.items()):
        if job_id not in file_job_steps:
            violate("undeclared_job", job_id, job_id, "file owner is not registered in the run configuration")
            continue
        steps = file_job_steps[job_id]
        for declaration in declarations:
            if declaration.step not in steps:
                violate("unknown_step", job_id, declaration.output_kind,
                        f"declared step {declaration.step} is not in the resolved configuration")
            claims.append(Claim(job_id, declaration.step, declaration.output_kind, declaration))
    file_claims = FileClaims(claims)
    tree = (admitted_run_tree(inputs, file_claims) if inputs.managed_publications else
            scan_run_tree(run_root, file_claims, max_files=inputs.max_files, run_id=inputs.run_id,
                          target_snapshot=inputs.target_snapshot))
    if tree.truncated:
        violate("run_tree_truncated", RUNTIME, "data",
                f"run tree enumeration stopped at {inputs.max_files} files; publication completeness is unknown")
    for error in tree.scan_errors:
        violate("run_tree_unreadable", RUNTIME, error, "run-owned files could not be enumerated")
    for error in tree.claim_errors:
        violate("invalid_attempt_claim", RUNTIME, error, "attempt provenance or pinned output contract is invalid")

    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def add_row(job_id: str, declaration: DatasetDeclaration, scope: str, **values: Any) -> dict[str, Any]:
        identity = dataset_id(inputs.run_id, job_id, declaration.step, scope, declaration.output_kind)
        if identity in seen_ids:
            violate("duplicate_dataset_id", job_id, declaration.output_kind, f"duplicate scope {scope}")
        seen_ids.add(identity)
        disposition = values.pop("disposition", declaration.disposition)
        row = {
            "schema": ROW_SCHEMA, "dataset_id": identity, "run_id": inputs.run_id, "job_id": job_id,
            "step": declaration.step, "output_kind": declaration.output_kind, "scope": scope,
            "family": declaration.family, "description": declaration.description,
            "dataset_schema": declaration.schema, "target_snapshot": inputs.target_snapshot,
            "sensitivity": declaration.sensitivity, "declared_disposition": declaration.disposition,
            "disposition": disposition, "query_route": declaration.query_route,
            "exception_reason": declaration.reason, "store": declaration.store,
            "producer": {"job": job_id, **_producer(inputs.handoffs.get(job_id))},
            "index": None, "artifacts": None, "record_count": None, "relation_count": None, **values,
        }
        rows.append(row)
        return row

    known_jobs = set(inputs.job_steps)
    claimed_shard_paths: set[str] = set()
    emitted: dict[tuple[str, str], int] = {}
    for shard in sorted(inputs.shards, key=shard_key):
        name, shard_id = shard_key(shard)
        job_id = str(shard.get("producer", {}).get("job") or "")
        claimed_shard_paths.add(str(shard["relative_path"]))
        if job_id not in known_jobs:
            violate("shard_without_registered_producer", job_id or RUNTIME, f"{name}/{shard_id}",
                    "accepted shard does not name a registered, configured producer job")
            continue
        scored = sorted(((item.claims_shard(name, shard_id), item) for item in inputs.declarations.get(job_id, ())
                         if item.store == "retrieval"), key=lambda pair: -pair[0])
        scored = [pair for pair in scored if pair[0] > 0]
        if not scored:
            violate("undeclared_shard", job_id, f"{name}/{shard_id}",
                    "emitted index shard is not claimed by any dataset declaration of its producer")
            continue
        if len(scored) > 1 and scored[0][0] == scored[1][0]:
            violate("ambiguous_shard_claim", job_id, f"{name}/{shard_id}",
                    f"claimed equally by {scored[0][1].output_kind} and {scored[1][1].output_kind}")
            continue
        declaration = scored[0][1]
        summary = shard_summary(run_root, shard)
        if not summary["counts_agree"]:
            violate("shard_counts_disagree", job_id, f"{name}/{shard_id}",
                    "entity or relation counts differ from the shard's recorded kind counts")
        coverage = _shard_coverage(summary, shard)
        producer = shard.get("producer", {})
        add_row(job_id, declaration, shard_id,
                disposition="unavailable" if coverage["state"] == "unavailable" else "indexed",
                index={"name": name, "shard_id": shard_id, "sha256": shard["sha256"],
                       "fingerprint": shard["fingerprint"], "schema": shard["schema"],
                       "entity_kinds": summary["entity_kinds"], "relation_kinds": summary["relation_kinds"]},
                record_count=summary["entity_count"], relation_count=summary["relation_count"],
                language=producer.get("language"), build_unit=producer.get("scope_id"),
                query_set=producer.get("query_set"), coverage=coverage)
        emitted[(job_id, declaration.output_kind)] = emitted.get((job_id, declaration.output_kind), 0) + 1

    try:
        owasp_shards, owasp_manifest = _owasp_shards(inputs)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        violate("invalid_owasp_publication", "job_owasp_control_assessment", "owasp",
                f"admitted workbench could not be verified: {exc}")
        owasp_shards, owasp_manifest = [], None
    for job_id, declarations in sorted(inputs.declarations.items()):
        for declaration in (item for item in declarations if item.store == "owasp"):
            by_family: dict[str, list[Mapping[str, Any]]] = {}
            for shard in owasp_shards:
                by_family.setdefault(str(shard.get("family")), []).append(shard)
            for family, members in sorted(by_family.items()):
                if family not in declaration.indexes:
                    violate("undeclared_shard", job_id, f"owasp/{family}", "workbench family is not declared")
                    continue
                gaps = [str(gap)[:300] for shard in members for gap in shard.get("gaps", ())]
                add_row(job_id, declaration, family,
                        index={"name": f"owasp/{family}", "shard_id": family, "manifest_sha256": owasp_manifest,
                               "sha256": digest(sorted(str(item.get("sha256")) for item in members)),
                               "shard_count": len(members)},
                        record_count=sum(int(item.get("record_count", 0)) for item in members),
                        coverage={"state": "partial" if gaps else "complete", "reason": gaps[0] if gaps else None,
                                  "gaps": gaps[:10], "gap_count": len(gaps), "truncation_count": 0})
                emitted[(job_id, declaration.output_kind)] = emitted.get((job_id, declaration.output_kind), 0) + 1

    # Handoff artifacts must be claimed by a declaration, a runtime receipt or an accepted shard.
    artifact_refs: dict[tuple[str, str, str], list[dict[str, str]]] = {}
    for job_id, handoff in sorted(inputs.handoffs.items()):
        if handoff is None:
            continue
        fingerprint = handoff.handoff.get("source_fingerprint")
        if fingerprint not in {inputs.target_snapshot, "none", None}:
            violate("snapshot_mismatch", job_id, handoff.path,
                    "accepted handoff is bound to a different target snapshot")
        if not inputs.declarations.get(job_id):
            violate("undeclared_job", job_id, job_id, "job published a handoff but declares no datasets")
        for artifact in handoff.handoff.get("artifacts", ()):
            path = str(artifact.get("path", ""))
            candidate = (run_root / path).resolve()
            if run_root.resolve() not in candidate.parents or not candidate.is_file():
                violate("dangling_artifact", job_id, path, "handoff artifact is missing from the run")
                continue
            try:
                verified_digest(run_root, candidate, artifact.get("sha256"))
            except ValueError:
                violate("artifact_hash_mismatch", job_id, path, "handoff artifact content changed")
                continue
            if path in claimed_shard_paths:
                continue
            claim = file_claims.file(path)
            if claim is None:
                if path.startswith("data/indices/"):
                    continue  # a superseded or unpublished shard file, reported below
                violate("unaccounted_handoff_artifact", job_id, path,
                        "published artifact is not claimed by any dataset declaration")
                continue
            refs = artifact_refs.setdefault(claim.key, [])
            if len(refs) < 5:
                refs.append({"reference": path, "sha256": str(artifact.get("sha256"))})

    for claim in claims:
        if claim.job_id != RUNTIME and claim.job_id not in inputs.job_steps:
            continue
        declaration = claim.declaration
        if declaration.disposition == "indexed" and not declaration.artifacts:
            continue
        group = tree.groups.get(claim.key)
        if group is None:
            continue
        if declaration.disposition == "indexed":
            continue  # backing files of an indexed dataset are accounted by its shard rows
        add_row(claim.job_id, declaration, "run",
                artifacts={**group.as_dict(), "references": artifact_refs.get(claim.key, [])},
                producer={"job": claim.job_id, "attempt_id": None, "handoff_sha256": None,
                          "basis": "file_ownership"},
                coverage={"state": "complete", "reason": None, "gaps": [], "gap_count": 0, "truncation_count": 0})
        emitted[(claim.job_id, declaration.output_kind)] = 1

    for claim in claims:
        if claim.job_id != RUNTIME and claim.job_id not in inputs.job_steps:
            continue
        declaration = claim.declaration
        if (claim.job_id, declaration.output_kind) in emitted or claim.job_id == RUNTIME:
            continue
        ran = inputs.handoffs.get(claim.job_id) is not None
        statuses = [status for unit, status in inputs.unit_statuses.get(claim.job_id, {}).items()
                    if unit.split(".")[0] == declaration.step]
        status_class, reason = _status_class(ran, statuses)
        if declaration.required and ran and status_class == "not_emitted":
            violate("missing_required_output", claim.job_id, declaration.output_kind,
                    "required dataset was not emitted by a completed job")
        add_row(claim.job_id, declaration, "run", disposition="unavailable",
                coverage={"state": "unavailable", "reason": reason, "status_class": status_class, "gaps": [reason],
                          "gap_count": 1, "truncation_count": 0})

    if tree.unaccounted_count:
        for path in tree.unaccounted:
            violate("unaccounted_file", RUNTIME, path, "run-owned file is not claimed by any dataset declaration")
    unreferenced = sorted(
        path for path in tree.shard_files
        if path not in claimed_shard_paths and not path.endswith(".sqlite.lock")
    )
    if unreferenced:
        warn("unreferenced_index_files", RUNTIME, "data/indices",
             f"{len(unreferenced)} index file(s) are outside the accepted set (superseded attempts, locks or "
             f"unpublished shards); first: {', '.join(unreferenced[:3])}")
    for conflict in inputs.shard_conflicts:
        violate("shard_conflict", RUNTIME, conflict, "two producers published different content for one shard")
    for row in rows:
        if row["disposition"] == "indexed" and not row["query_route"]:
            violate("indexed_without_route", row["job_id"], row["output_kind"], "indexed dataset has no query route")
        if row["disposition"] in {"artifact_only", "protected"} and not row["exception_reason"]:
            violate("exception_without_reason", row["job_id"], row["output_kind"], "missing exception reason")
    file_ownership = []
    for (job_id, step, output_kind, attempt_id), group in sorted(tree.ownership.items()):
        provenance = tree.attempts.get((job_id, attempt_id), {
            "attempt_id": None, "dagster_run_id": None, "claim": None,
            "contract_basis": "shared_or_run_scoped", "dataset_contract_sha256": None,
        })
        file_ownership.append({
            "job_id": job_id, "step": step, "output_kind": output_kind,
            "accounting_only": True, "in_publication_stage": job_id in inputs.job_steps,
            **provenance, **group.as_dict(), "sample_paths": group.samples,
        })
    for (job_id, attempt_id), provenance in sorted(tree.attempts.items()):
        if provenance["contract_basis"] == "current_declarations_missing_claim":
            warn("attempt_provenance_unavailable", job_id, attempt_id,
                 "files match current declarations but no attempt claim identifies their invocation")
    for job_id, upstream in sorted(inputs.consumes.items()):
        if inputs.handoffs.get(job_id) is None:
            continue
        for consumed in upstream:
            if consumed in known_jobs and inputs.handoffs.get(consumed) is None:
                warn("upstream_not_run", job_id, consumed, "a consumed upstream job has no accepted handoff")

    repairs = [{"code": "restored_dropped_shard", "job_id": str(shard.get("producer", {}).get("job")),
                "subject": "/".join(shard_key(shard)),
                "detail": "shard was published by its producer but absent from the previously accepted set"}
               for shard in sorted(inputs.restored_shards, key=shard_key)]
    rows.sort(key=lambda row: (row["job_id"], row["step"], row["output_kind"], row["scope"]))
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["disposition"]] = counts.get(row["disposition"], 0) + 1
    return {
        "schema": INVENTORY_SCHEMA, "run_id": inputs.run_id, "target_snapshot": inputs.target_snapshot,
        "rows": rows, "disposition_counts": dict(sorted(counts.items())),
        "file_ownership": file_ownership,
        "run_tree": {"file_count": tree.file_count, "truncated": tree.truncated,
                     "audit_scope": "accepted_publications" if inputs.managed_publications else "full_customer_evidence",
                     "scratch_audited": not inputs.managed_publications,
                     "scan_errors": tree.scan_errors[:50],
                     "unaccounted_count": tree.unaccounted_count, "unreferenced_index_files": len(unreferenced)},
        "audit": {"schema": AUDIT_SCHEMA, "status": "FAILED" if violations else "PASSED",
                  "violations": violations, "warnings": warnings, "repairs": repairs},
    }
