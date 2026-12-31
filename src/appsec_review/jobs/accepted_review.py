"""Shared, model-free verification of the accepted inference review and its bound artifacts.

Nothing here reinterprets a claim state or a ``ship-block-policy/1`` status. The gate proves that the
accepted handoff, the merged claim ledger, the finding packages, the score packages and the package
manifests still hash to what was accepted and still agree with one another, then projects their
accepted fields. Any disagreement is an :class:`IntegrityError`, which fails the job.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import hashlib
from itertools import zip_longest
import json
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Mapping, Sequence

from appsec_review.indexing.store import AcceptedHandoff, accepted_handoff
from appsec_review.jobs import artifacts as A, bound_artifacts
from appsec_review.jobs.bound_artifacts import (
    artifact_ref,
    read_bound_json,
    resolve_bound,
)
from appsec_review.review import ship_block
from appsec_review.review.decision_audit.reader import (
    AcceptedAudit,
    verify_decision_audit,
)
from appsec_review.review.identity import sha256_hex
from appsec_review.review.ledger import project
from appsec_review.review.models import CellRecord, ClaimState, GapClass, IntegrityError, Lane, make_gap
from appsec_review.review.packages import verify_package_manifest
from appsec_review.runtime.artifacts import Artifact
from appsec_review.storage import canonical_json
from appsec_review.storage.whole_file import read_file_text

if TYPE_CHECKING:
    from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
    from appsec_review.retrieval.core import RetrievalCore

REVIEW_JOB = "job_inference_security_review"
REVIEW_SCHEMA = "appsec-review/inference-security-review/1"
DEGRADED_REVIEW_HANDOFF_SCHEMA = "appsec-review/degraded-review-handoff/1"
HANDOFF_SCHEMA = "appsec-review/inference-review-handoff/3"
DIMENSIONS = ("technical_severity", "exploitability_confidence", "environmental_business_impact",
              "remediation_priority")

SOURCE_CONTEXT_ARTIFACTS: tuple[Artifact, ...] = (
    A.ARTIFACT_CATALOG,
    A.ARCHIVE_MEMBERS,
    A.ARTIFACT_RELATIONSHIPS,
    A.ARTIFACT_INDEX_SUMMARY,
    A.ARTIFACT_SECURITY_OBSERVATIONS,
    A.BINARY_FUNCTIONS,
    A.BINARY_PSEUDO_C,
    A.BINARY_EVIDENCE_SUMMARY,
    A.CBMC_PLAN,
    A.CBMC_RESULTS,
    A.CBMC_COVERAGE,
    A.CBMC_SUMMARY,
    A.CBMC_RAW,
    A.CHANGE_CONTEXT,
    A.CHANGE_CONTEXT_DOCUMENTS,
    A.CHANGE_OPERATOR_EXPORTS,
    A.CI_OBSERVATIONS,
    A.CI_FINDINGS,
    A.CI_DOCUMENTS,
    A.CLANG_STATIC_OBSERVATIONS,
    A.CLANG_STATIC_SCOPE_COVERAGE,
    A.CODE_GRAPH_FACTS,
    A.ALTERNATE_CPG_INDEX,
    A.CODEQL_PREDECESSOR_IMPORT,
    A.CODEQL_GRAPH_EXPORT,
    A.CODEQL_OBSERVATIONS,
    A.CODEQL_PLAN_AND_SUMMARY,
    A.CPG_GRAPH_COVERAGE,
    A.CPG_SCOPE_COVERAGE,
    A.CPP_BUILD_GRAPH,
    A.CLANG_AST,
    A.LLVM_IR,
    A.INFER_OBSERVATIONS,
    A.CPP_BINARY_SYMBOLS,
    A.CPP_BLOCKED_BRANCHES,
    A.CLANGD_SYMBOLS,
    A.CLANGD_COVERAGE,
    A.NORMALIZED_SYMBOLS,
    A.SYMBOL_COVERAGE,
    A.NATIVE_ADVISORY_OBSERVATIONS,
    A.LIBRARY_REACHABILITY_OBSERVATIONS,
    A.DEPENDENCY_CONTEXT,
    A.DEPENDENCY_HANDOFF,
    A.STATIC_TOOL_OBSERVATIONS,
    A.LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    A.BUILD_ACTIONS,
    A.JVM_BUILD_ACTIONS,
    A.LANGUAGE_BUILD_RECEIPTS,
    A.BUILD_WORKSPACES,
    A.BUILD_SECURITY,
    A.BUILD_SECURITY_DOCUMENTS,
    A.PROFILE_DATA,
    A.PROFILE_DATA_HANDOFF,
    A.ACCEPTED_INPUT_SUMMARY,
    A.CROSS_DOMAIN_LINKS,
    A.PRECOMPUTED_PRODUCTS,
    A.REVIEW_INDEX_MANIFEST,
    A.VALIDATION_SNAPSHOT,
    A.PRIORITY_ITEMS,
    A.PRIORITIZATION_DOCUMENTS,
    A.TAG_ASSIGNMENTS,
    A.TAGGING_DOCUMENTS,
    A.HISTORY_SIGNALS,
    A.HISTORY_DOCUMENTS,
    A.SVF_ALIAS_SETS,
    A.SVF_ALIAS_SCOPE_COVERAGE,
    A.PLANNING_FEEDBACK_CACHE,
    A.ANALYSIS_PLAN,
    A.ANALYSIS_PLAN_DOCUMENTS,
    A.TARGET_ARTIFACT_INPUTS,
    A.SOURCE_FILES,
    A.DECLARATION_SYMBOLS,
    A.COMPONENTS,
    A.TARGET_DOCUMENTS,
    A.BUILD_UNITS,
    A.CATALOG_DOCUMENTS,
    A.TEST_COVERAGE,
    A.TEST_COVERAGE_HANDOFF,
    A.GENERATED_DFD,
    A.GENERATED_THREAT_MODEL,
    A.GENERATED_MODEL_EVIDENCE,
    A.GENERATED_MODEL_VIEWS,
    A.GENERATED_TM7,
    A.GENERATED_OTM,
    A.GENERATED_THREAT_SARIF,
    A.THREAT_MODEL_DOCUMENTS,
    A.THREAT_MODEL_OBSERVATIONS,
    A.TREE_SITTER_AST,
    A.TREE_SITTER_COVERAGE,
    A.TREE_SITTER_NODE_SHARDS,
    A.GENERATED_SOURCE_BACKING,
)

AUDIT_SOURCE_ARTIFACTS: tuple[Artifact, ...] = (
    A.ARTIFACT_SECURITY_OBSERVATIONS,
    A.CI_OBSERVATIONS,
    A.CLANG_STATIC_OBSERVATIONS,
    A.CODEQL_OBSERVATIONS,
    A.INFER_OBSERVATIONS,
    A.NATIVE_ADVISORY_OBSERVATIONS,
    A.LIBRARY_REACHABILITY_OBSERVATIONS,
    A.STATIC_TOOL_OBSERVATIONS,
    A.BUILD_SECURITY,
    A.PRECOMPUTED_PRODUCTS,
    A.THREAT_MODEL_OBSERVATIONS,
    A.VALIDATION_SNAPSHOT,
)


def dedup_artifacts(*artifacts: Artifact) -> tuple[Artifact, ...]:
    """Return ``artifacts`` in first-seen order without duplicate ``(job, name)`` pairs."""
    seen: set[tuple[str, str]] = set()
    ordered: list[Artifact] = []
    for item in artifacts:
        key = (item.job, item.name)
        if key not in seen:
            seen.add(key)
            ordered.append(item)
    return tuple(ordered)


def accepted_handoff_binding(
    run_root: Path,
    job_id: str,
    *,
    lookup: Callable[[Path, str], AcceptedHandoff | None] | None = None,
) -> tuple[AcceptedHandoff, dict[str, str]] | None:
    """Resolve an accepted job handoff along with a real, hash-verifiable file reference."""
    resolved_root = Path(run_root).resolve()
    loader = accepted_handoff if lookup is None else lookup
    legacy_pointer = resolved_root / "data" / "jobs" / job_id / "latest.json"
    if loader is accepted_handoff and legacy_pointer.is_symlink():
        raise ValueError(f"accepted {job_id} pointer is a symbolic link")
    accepted = loader(resolved_root, job_id)
    if accepted is None:
        if loader is accepted_handoff and legacy_pointer.exists():
            raise ValueError(f"accepted {job_id} pointer is malformed or unavailable")
        return None
    if not str(accepted.path).startswith("jobs/"):
        if loader is accepted_handoff and legacy_pointer.is_file():
            pointer = json.loads(legacy_pointer.read_text(encoding="utf-8"))
            if (
                not isinstance(pointer, Mapping)
                or pointer.get("handoff_path") != accepted.path
                or pointer.get("handoff_sha256") != accepted.sha256
            ):
                raise ValueError(f"accepted {job_id} handoff changed after it was recorded")
        ref = {"path": accepted.path, "sha256": accepted.sha256}
        return accepted, ref

    result_rel = (accepted.handoff.get("resolving_paths") or {}).get("result")
    result_path = (resolved_root / result_rel).resolve() if isinstance(result_rel, str) else None
    status_path = (resolved_root / accepted.path).resolve()
    if result_path is not None and result_path.is_file():
        ref = artifact_ref(resolved_root, result_path)
    elif status_path.is_file():
        ref = artifact_ref(resolved_root, status_path)
    else:
        ref = {"path": accepted.path, "sha256": accepted.sha256}

    attempt_dir = status_path.parent
    enriched = dict(accepted.handoff)
    status_doc: Mapping[str, Any] = {}
    claim_doc: Mapping[str, Any] = {}
    if result_path is not None and result_path.is_file():
        try:
            loaded_result = json.loads(read_file_text(result_path))
            if isinstance(loaded_result, Mapping) and loaded_result.get("degraded_after_retry_fault") is True:
                enriched["degraded_after_retry_fault"] = True
                enriched["degraded_units"] = list(loaded_result.get("degraded_units") or ())
                if isinstance(loaded_result.get("outputs"), Mapping):
                    enriched["outputs"] = dict(loaded_result["outputs"])
                if isinstance(loaded_result.get("gaps"), list):
                    enriched["gaps"] = list(loaded_result["gaps"])
        except (OSError, ValueError):
            pass
    if status_path.is_file():
        try:
            loaded_status = json.loads(status_path.read_text(encoding="utf-8"))
            if isinstance(loaded_status, Mapping):
                status_doc = loaded_status
        except (OSError, ValueError):
            pass
    claim_path = attempt_dir / "claim.json"
    if claim_path.is_file():
        try:
            loaded_claim = json.loads(claim_path.read_text(encoding="utf-8"))
            if isinstance(loaded_claim, Mapping):
                claim_doc = loaded_claim
        except (OSError, ValueError):
            pass

    resolving_paths = dict(enriched.get("resolving_paths") or {})
    if resolved_root in attempt_dir.parents:
        resolving_paths.setdefault("attempt", attempt_dir.relative_to(resolved_root).as_posix())
    enriched["resolving_paths"] = resolving_paths
    if not enriched.get("completed_at"):
        completed_at = status_doc.get("completed_at") or claim_doc.get("started_at")
        if isinstance(completed_at, str) and completed_at:
            enriched["completed_at"] = completed_at
    if not enriched.get("started_at"):
        started_at = status_doc.get("started_at") or claim_doc.get("started_at")
        if isinstance(started_at, str) and started_at:
            enriched["started_at"] = started_at
    if not enriched.get("resolved_config_sha256"):
        cfg_sha = claim_doc.get("resolved_config_sha256")
        if isinstance(cfg_sha, str) and cfg_sha:
            enriched["resolved_config_sha256"] = cfg_sha
    if not enriched.get("evidence_target_snapshot"):
        ev_snap = next(
            (
                v
                for v in (
                    claim_doc.get("evidence_target_snapshot"),
                    status_doc.get("source_fingerprint"),
                    enriched.get("target_snapshot"),
                )
                if isinstance(v, str) and v and v != "none"
            ),
            "none",
        )
        enriched["evidence_target_snapshot"] = str(ev_snap)
    if not enriched.get("implementation_identity"):
        impl_id = status_doc.get("implementation_identity") or claim_doc.get("implementation_identity")
        if isinstance(impl_id, str) and impl_id:
            enriched["implementation_identity"] = impl_id
    if not enriched.get("schema_identity"):
        schema_id = status_doc.get("schema_identity") or claim_doc.get("schema_identity")
        if isinstance(schema_id, str) and schema_id:
            enriched["schema_identity"] = schema_id
    if not enriched.get("upstream_handoff_sha256") and isinstance(
        claim_doc.get("upstream_attempts"), Mapping
    ):
        up_digests: dict[str, str] = {}
        for up_job, entries in claim_doc["upstream_attempts"].items():
            if not isinstance(up_job, str):
                continue
            inst = "default"
            att_id = ""
            if isinstance(entries, Mapping):
                if "default" in entries and isinstance(entries["default"], str):
                    att_id = entries["default"]
                elif entries:
                    first_k, first_v = next(iter(entries.items()))
                    if isinstance(first_k, str) and isinstance(first_v, str):
                        inst, att_id = first_k, first_v
            elif isinstance(entries, Sequence) and not isinstance(entries, (str, bytes)) and entries:
                first = entries[0]
                if isinstance(first, Mapping):
                    inst = str(first.get("instance") or "default")
                    att_id = str(first.get("attempt_id") or "")
            if not att_id:
                continue
            up_dir = resolved_root / "jobs" / up_job / inst / att_id
            up_res = up_dir / "result.json"
            up_stat = up_dir / "status.json"
            if up_res.is_file():
                up_digests[up_job] = artifact_ref(resolved_root, up_res)["sha256"]
            elif up_stat.is_file():
                up_digests[up_job] = artifact_ref(resolved_root, up_stat)["sha256"]
        enriched["upstream_handoff_sha256"] = up_digests

    aligned = AcceptedHandoff(
        job_id=accepted.job_id,
        handoff=enriched,
        sha256=ref["sha256"],
        path=ref["path"],
    )
    return aligned, ref


def accepted_handoff_digests(
    run_root: Path,
    job_id: str,
    *,
    lookup: Callable[[Path, str], AcceptedHandoff | None] | None = None,
) -> frozenset[str]:
    """All valid handoff digests (synthetic envelope and on-disk result/handoff file) for ``job_id``."""
    resolved_root = Path(run_root).resolve()
    loader = accepted_handoff if lookup is None else lookup
    raw = loader(resolved_root, job_id)
    if raw is None:
        return frozenset()
    bound = accepted_handoff_binding(resolved_root, job_id, lookup=loader)
    if bound is None:
        return frozenset({raw.sha256})
    return frozenset({raw.sha256, bound[1]["sha256"]})


def open_source_context_core(
    run_root: Path,
    manifest: Mapping[str, Any] | Path | None = None,
    *,
    limits: Any | None = None,
) -> RetrievalCore:
    """Open the bounded source-context RetrievalCore against the verified manifest."""
    if limits is None:
        return bound_artifacts.source_context_core(run_root, manifest)
    return bound_artifacts.source_context_core(run_root, manifest, limits=limits)


@dataclass(frozen=True, slots=True)
class VerifiedReview:
    """The re-verified, projected accepted state the classifier works from."""

    document: dict[str, Any]
    decision_audit: AcceptedAudit | None = None
    degraded_after_retry_fault: bool = False
    degraded_reason: str | None = None


def is_degraded_review_document(document: Mapping[str, Any]) -> bool:
    return isinstance(document, Mapping) and document.get("degraded_after_retry_fault") is True


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise IntegrityError(message)


def _unit_output(outputs: Mapping[str, Any], unit_id: str) -> Mapping[str, Any]:
    value = outputs.get(unit_id)
    _require(isinstance(value, Mapping), f"accepted review handoff lacks the output of {unit_id}")
    return value


def _ref(value: Any, what: str) -> dict[str, str]:
    _require(isinstance(value, Mapping) and isinstance(value.get("path"), str)
             and isinstance(value.get("sha256"), str), f"accepted review handoff lacks a {what} reference")
    return {"path": value["path"], "sha256": value["sha256"]}


def _dimension(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    return {"scale": value["scale"], "rating": value["rating"], "value": value.get("value")}


def project_score(reference: Mapping[str, str], package: Mapping[str, Any]) -> dict[str, Any]:
    """The four separate score dimensions of one score package; they are never combined."""
    native = package.get("native") or {}
    provider = package["provider"]
    return {
        "score_id": package["score_id"], "sha256": reference["sha256"],
        "provider": {"id": provider["id"], "interface": provider["interface"],
                     "implementation": provider["implementation"]},
        "native": {"nomenclature": native.get("nomenclature"), "rating": native.get("rating"),
                   "score": native.get("score")},
        **{name: _dimension(package.get(name)) for name in DIMENSIONS},
        "missing_factors": sorted(package.get("missing_factors", ())),
        "severity_assessment": dict(package["severity_assessment"]),
    }


def project_finding(reference: Mapping[str, str], package: Mapping[str, Any],
                    scores: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """The accepted fields of one finding package; the ship-block decision is copied verbatim."""
    block = package["ship_block"]
    severity = block["inputs"]["technical_severity"]
    return {
        "finding_package_id": package["finding_package_id"], "sha256": reference["sha256"],
        "path": reference["path"], "claim_id": package["claim_id"], "adjudication_id": package["adjudication_id"],
        "lane": package["lane"], "state": package["state"], "label": package["label"], "title": package["title"],
        "ship_block": {
            "policy": block["policy"], "policy_sha256": block["policy_sha256"], "status": block["status"],
            "reasons": list(block["reasons"]), "technical_severity": severity["rating"],
            "technical_severity_score_id": severity["score_id"],
            "technical_severity_floor": severity["severity_floor"],
            "technical_severity_ceiling": severity["severity_ceiling"],
            "missing_factors": list(severity["missing_factors"]),
            "distinct_verification_required": block["conditions"]["distinct_verification_required"],
            "verifier_model_distinct": block["conditions"]["verifier_model_distinct"]},
        "independence": dict(package["independence"]),
        "judge_verdict": None if package["judge_verdict"] is None else {
            "verdict": package["judge_verdict"]["verdict"],
            "disagrees_with_state": package["judge_verdict"]["disagrees_with_state"],
            "verdict_ids": [item["verdict_id"] for item in package["judge_verdict"]["judges"]]},
        "verification_review_id": package["verification_review_id"],
        "direct_evidence": list(package["direct_evidence"]),
        "analyst_assessed_evidence": list(package["analyst_assessed_evidence"]),
        "missing_predicates": list(package["missing_predicates"]),
        "gap_ids": list(package["gaps"]),
        "scores": list(scores),
        "poc": None if package["poc"] is None else {"status": package["poc"]["status"],
                                                     "result_id": package["poc"]["result_id"]},
        "attack_chains": list(package["attack_chains"]),
    }


def _verify_ledger(run_root: Path, outputs: Mapping[str, Any], review: Mapping[str, Any]
                   ) -> tuple[dict[str, str], dict[str, str], dict[str, str], Any, Mapping[str, Any] | None]:
    # The accepted handoff keeps only each unit's artifact reference; the ledger, its projection and
    # their hashes are the receipt and its sibling files.
    receipt_ref = _ref(_unit_output(outputs, "publication.publish_claim_ledger").get("artifact"), "ledger receipt")
    receipt = read_bound_json(run_root, receipt_ref)
    _require(receipt.get("schema") == "appsec-review/claim-ledger-head/1"
             and receipt.get("ledger_head_sha256") == review["ledger_head_sha256"]
             and receipt.get("projection_sha256") == review["projection_sha256"],
             "claim ledger receipt does not match the handoff")
    directory = PurePosixPath(receipt_ref["path"]).parent
    ledger_ref = {"path": (directory / "claim-ledger.jsonl").as_posix(), "sha256": receipt["ledger_sha256"]}
    projection_ref = {"path": (directory / "projection.json").as_posix(), "sha256": receipt["projection_file_sha256"]}
    ledger_path = resolve_bound(run_root, ledger_ref)
    resolve_bound(run_root, projection_ref)
    paths = []
    for shard in review["shards"]:
        path = resolve_bound(run_root, shard)
        with path.open("rb") as stream:
            _require(sum(1 for _ in stream) == shard["rows"], f"ledger shard row count changed: {shard['path']}")
        paths.append(path)
    from appsec_review.jobs.job_inference_security_review import stages

    merged = stages.merge_verified(paths)                      # also proves the hash chain per shard
    _require(merged.head == review["ledger_head_sha256"], "claim ledger head does not match the handoff")
    ledger = project(merged.events)
    _require(ledger.sha256() == review["projection_sha256"], "claim projection does not match the handoff")
    with ledger_path.open("rb") as published:
        _require(all(line == event for line, event in zip_longest(published, merged.events.raws())),
                 "published claim ledger does not revalidate from its shards")
    _require(projection_ref["sha256"] == review["projection_sha256"],      # one hash: of the same canonical bytes
             "published claim projection does not revalidate from the ledger")
    _require([gap.gap_id for gap in ledger.gaps] == list(review["gap_ids"]),
             "handoff gap identifiers do not match the claim ledger")
    return receipt_ref, ledger_ref, projection_ref, ledger, receipt.get("attack_chain_check")


def _active_chains_by_claim(ledger: Any) -> dict[str, list[str]]:
    """The sorted chains, accepted or supported with limits, that each claim is a component of."""
    chains: dict[str, set[str]] = {}
    for chain_id, chain in ledger.attack_chains.items():
        if chain.decision is not None and chain.decision.status.value in ("confirmed", "qualified_supported"):
            for component in chain.proposal.components:
                chains.setdefault(component.claim_id, set()).add(chain_id)
    return {claim_id: sorted(names) for claim_id, names in chains.items()}


def _verify_package_manifests(run_root: Path, outputs: Mapping[str, Any], review: Mapping[str, Any]
                             ) -> list[dict[str, str]]:
    contents = {}
    bindings = []
    verified: dict[tuple[str, str], tuple[Mapping[str, Any], list[dict[str, str]]]] = {}
    for lane in ("lead", "hunt"):
        set_ref = _ref(_unit_output(outputs, f"packages.assemble_{lane}_packages").get("artifact"), f"{lane} package set")
        document = read_bound_json(run_root, set_ref)
        reference = _ref(document.get("package_manifest"), f"{lane} package manifest")
        # Both lanes normally name one manifest: its packages and contexts are read once.
        key = (reference["path"], reference["sha256"])
        if key not in verified:
            manifest = verify_package_manifest(resolve_bound(run_root, reference), run_root=run_root)
            contexts = [{"path": (PurePosixPath(reference["path"]).parent / context["path"]).as_posix(),
                         "sha256": context["sha256"]} for context in manifest["unit_contexts"]]
            for context_ref in contexts:
                resolve_bound(run_root, context_ref)
            verified[key] = manifest, contexts
        manifest, contexts = verified[key]
        _require(manifest["content_sha256"] == document["package_manifest_content_sha256"],
                 f"{lane} package manifest does not match its lane document")
        contents[lane] = manifest["content_sha256"]
        bindings.extend((set_ref, reference))
        bindings.extend(contexts)
        if manifest.get("behavior_model") is not None:
            model = manifest["behavior_model"]
            bindings.append(_ref(model["handoff"], "generated-model handoff"))
            bindings.extend(_ref(item, "generated-model artifact") for item in model["artifacts"].values())
        for package in document["packages"]:
            package_ref = _ref(package, f"{lane} review package")
            resolve_bound(run_root, package_ref)
            bindings.append(package_ref)
    _require(contents["hunt"] == review["package_manifest_sha256"],
             "hunt package manifest does not match the handoff")
    _require(contents["lead"] == review.get("lead_package_manifest_sha256"),
             "lead package manifest does not match the handoff")
    return bindings


def poc_candidate_agrees(candidate: Mapping[str, Any], package: Mapping[str, Any] | None,
                         listed_sha256: str | None, *, judge_cells: Sequence[CellRecord]) -> bool:
    """Whether a ``poc_candidates`` row restates its finding package exactly.

    The candidate must name its package by identity and accepted digest and repeat the package's claim,
    state and judge verdict. A package no judge saw carries ``judge_verdict`` null (the judge is an
    escalation, review protocol v3 D9) and agrees only with a candidate marked ``not_convened``; a judged
    package agrees only with a candidate carrying that judge's verdict. The accepted loader supplies
    the claim's terminal judge cells: a selected judge without an admitted verdict is not nonselection.
    """
    from appsec_review.jobs.job_inference_security_review import stages

    if package is None or listed_sha256 is None or listed_sha256 != candidate["finding_package"]["sha256"]:
        return False
    if package["claim_id"] != candidate["claim_id"] or package["state"] != candidate["state"]:
        return False
    judged = package["judge_verdict"]
    if judged is None:
        return not judge_cells and candidate["judge_verdict"] == stages.JUDGE_NOT_CONVENED
    return (bool(judge_cells)
            and stages.judge_review_complete(judge_cells, {item["cell_id"] for item in judged["judges"]})
            and judged["verdict"] == candidate["judge_verdict"])


def _load_degraded_accepted_review(
    run_root: Path,
    accepted: AcceptedHandoff,
    job_handoff_ref: dict[str, str],
    *,
    include_decision_audit: bool,
) -> VerifiedReview:
    """Project a verified empty/degraded review state when ``job_inference_security_review`` degraded after retry fault."""
    from appsec_review.config.inference_review import DecisionAuditSettings

    job_handoff = accepted.handoff
    outputs = job_handoff.get("outputs") if isinstance(job_handoff.get("outputs"), Mapping) else {}
    raw_pub = outputs.get("publication.publish_handoff") if isinstance(outputs, Mapping) else None
    resolving_paths = job_handoff.get("resolving_paths") if isinstance(job_handoff.get("resolving_paths"), Mapping) else {}
    attempt_rel = resolving_paths.get("attempt")
    if isinstance(attempt_rel, str) and attempt_rel:
        attempt_dir = (run_root / attempt_rel).resolve()
    else:
        attempt_dir = resolve_bound(run_root, job_handoff_ref).parent.resolve()
    _require(run_root in attempt_dir.parents, "degraded review attempt escapes run root")

    claim_doc: Mapping[str, Any] = {}
    claim_path = attempt_dir / "claim.json"
    if claim_path.is_file():
        try:
            loaded_claim = json.loads(claim_path.read_text(encoding="utf-8"))
            if isinstance(loaded_claim, Mapping):
                claim_doc = loaded_claim
        except (OSError, ValueError):
            claim_doc = {}

    manifest_ref: dict[str, str] | None = None
    scope_unit = outputs.get("scope.accept_manifest") if isinstance(outputs, Mapping) else None
    if (
        isinstance(scope_unit, Mapping)
        and not scope_unit.get("degraded_after_retry_fault")
        and isinstance(scope_unit.get("artifact"), Mapping)
    ):
        scope_art = _ref(scope_unit["artifact"], "accepted scope")
        scope_doc = read_bound_json(run_root, scope_art)
        if isinstance(scope_doc.get("manifest_path"), str) and isinstance(scope_doc.get("manifest_sha256"), str):
            manifest_ref = {
                "path": scope_doc["manifest_path"],
                "sha256": scope_doc["manifest_sha256"],
            }
            resolve_bound(run_root, manifest_ref)
    if manifest_ref is None:
        in_path = claim_doc.get("input_manifest_path")
        in_sha = claim_doc.get("input_manifest_sha256")
        _require(
            isinstance(in_path, str) and bool(in_path) and isinstance(in_sha, str) and bool(in_sha),
            "degraded review handoff lacks a verifiable input manifest reference",
        )
        manifest_ref = {"path": in_path, "sha256": in_sha}
        manifest_doc = read_bound_json(run_root, manifest_ref)
        _require(
            manifest_doc.get("run_id") == run_root.name,
            "degraded review input manifest belongs to another run",
        )

    def _resolve_degraded_file(key: str, default_rel: str, what: str) -> dict[str, str]:
        cand = raw_pub.get(key) if isinstance(raw_pub, Mapping) else None
        if isinstance(cand, Mapping) and isinstance(cand.get("path"), str) and isinstance(cand.get("sha256"), str):
            ref_obj = {"path": cand["path"], "sha256": cand["sha256"]}
            resolve_bound(run_root, ref_obj)
            return ref_obj
        fallback_path = (attempt_dir / "out" / default_rel).resolve()
        _require(fallback_path.is_file(), f"degraded review handoff lacks synthesized {what} artifact")
        return artifact_ref(run_root, fallback_path)

    review_ref = _resolve_degraded_file(
        "artifact", "scores_and_findings/degraded-inference-review-handoff.json", "review handoff"
    )
    review_doc = read_bound_json(run_root, review_ref)
    _require(
        isinstance(review_doc, Mapping)
        and review_doc.get("degraded_after_retry_fault") is True
        and review_doc.get("run_id") == run_root.name,
        "degraded review handoff artifact is missing typed degradation marker or run binding",
    )
    ledger_ref = _resolve_degraded_file("claim_ledger", "claim_ledger/claim-ledger.jsonl", "claim ledger")
    projection_ref = _resolve_degraded_file("projection", "claim_ledger/projection.json", "projection")
    coverage_ref = _resolve_degraded_file("coverage_matrix", "claim_ledger/coverage-matrix.json", "coverage matrix")

    degraded_units = list(
        (raw_pub.get("degraded_units") if isinstance(raw_pub, Mapping) else None)
        or job_handoff.get("degraded_units")
        or ("publication.publish_handoff",)
    )
    raw_gaps = (
        (raw_pub.get("gaps") if isinstance(raw_pub, Mapping) else None)
        or review_doc.get("gaps")
        or job_handoff.get("gaps")
        or ()
    )
    first_gap_msg = ""
    if isinstance(raw_gaps, Sequence) and not isinstance(raw_gaps, (str, bytes)) and raw_gaps:
        g0 = raw_gaps[0]
        first_gap_msg = str(g0.get("reason") or g0) if isinstance(g0, Mapping) else str(g0)
    degraded_reason = (
        first_gap_msg[:300]
        if first_gap_msg
        else f"job_inference_security_review degraded after retry fault in {', '.join(str(u) for u in degraded_units)}"[:300]
    )
    synthetic_gap = make_gap(GapClass.WORKER_GAP, REVIEW_JOB, degraded_reason)

    cfg_sha = str(claim_doc.get("resolved_config_sha256") or "")
    if len(cfg_sha) != 64:
        cfg_sha = sha256_hex({"run_id": run_root.name, "degraded_review": True})
    sb_policy_sha = ship_block.policy_sha256(ship_block.ShipBlockSettings(), True)
    sb_summary = ship_block.summarize(())

    extra_refs: list[dict[str, str]] = [manifest_ref]
    status_rel = resolving_paths.get("status")
    if isinstance(status_rel, str) and status_rel:
        st_path = (run_root / status_rel).resolve()
        if st_path.is_file():
            extra_refs.append(artifact_ref(run_root, st_path))

    binding_pairs = {
        (item["path"], item["sha256"])
        for item in (job_handoff_ref, *extra_refs, review_ref, ledger_ref, projection_ref, coverage_ref)
    }
    document: dict[str, Any] = {
        "run_id": run_root.name,
        "degraded_after_retry_fault": True,
        "degraded_reason": degraded_reason,
        "degraded_units": [str(u) for u in degraded_units],
        "_manifest_ref": dict(manifest_ref),
        "review": {
            "status": "DEGRADED",
            "review_incomplete": True,
            "accepted_manifest_sha256": manifest_ref["sha256"],
            "configuration_sha256": cfg_sha,
            "ledger_head_sha256": ledger_ref["sha256"],
            "projection_sha256": projection_ref["sha256"],
            "ship_block_policy_sha256": sb_policy_sha,
            "package_manifest_sha256": manifest_ref["sha256"],
            "lead_package_manifest_sha256": manifest_ref["sha256"],
        },
        "inputs": {
            "job_handoff": job_handoff_ref,
            "review_handoff": review_ref,
            "claim_ledger": ledger_ref,
            "projection": projection_ref,
            "coverage_matrix": coverage_ref,
        },
        "accounting": {
            "outcome": "DEGRADED",
            "review_incomplete": True,
            "incomplete_gap_ratio": 0.25,
            "gap_ratio": 1.0,
            "claims_total": 0,
            "duplicate_proposals": 0,
            "claims_by_state": {state.value: 0 for state in ClaimState},
            "gaps_by_class": {
                gap_cls.value: (1 if gap_cls is GapClass.WORKER_GAP else 0)
                for gap_cls in GapClass
            },
        },
        "lanes": [
            {
                "lane": lane_item.value,
                "outcome": "DEGRADED",
                "gapped_cells": 0,
                "gapped_packages": 1,
                "cells_missing": 0,
                "gap_ratio": 1.0,
                "review_incomplete": True,
            }
            for lane_item in Lane
        ],
        "ship_block": {
            "policy": sb_summary["policy"],
            "policy_sha256": sb_policy_sha,
            "by_status": sb_summary["by_status"],
            "by_lane": sb_summary["by_lane"],
        },
        "verification": {
            "require_distinct_model_for_ship_blocking": True,
            "distinct": False,
            "warning": "upstream inference review degraded after retry fault",
        },
        "coverage": {
            "rows": 0,
            "summary": {},
            "statement": "upstream inference review degraded after retry fault; zero coverage certified",
        },
        "partition": {"confirmed": [], "supported": []},
        "possible_duplicate_pairs": 0,
        "packages": [],
        "gap_ids": [synthetic_gap.gap_id],
        "bindings": [{"path": path, "sha256": digest} for path, digest in sorted(binding_pairs)],
    }
    if not include_decision_audit:
        return VerifiedReview(
            document,
            None,
            degraded_after_retry_fault=True,
            degraded_reason=degraded_reason,
        )
    unavailable_audit = AcceptedAudit(
        reference=None,
        manifest=None,
        records=(),
        continuations=(),
        reads=(),
        settings=DecisionAuditSettings(enabled=True),
        accepted_handoff_sha256=job_handoff_ref["sha256"],
        unavailable_reason="input_unavailable",
    )
    return VerifiedReview(
        document,
        unavailable_audit,
        degraded_after_retry_fault=True,
        degraded_reason=degraded_reason,
    )


def load_accepted_review(run_root: Path, schemas: SchemaSet, *, max_packages: int,
                         include_decision_audit: bool = False, hunter_cell: str | None = None,
                         full_chain_check: bool = False) -> VerifiedReview:
    """Verify accepted review state; protected audit consumption requires an explicit caller opt-in.

    The inference review checked every attack chain and recorded the files it read. This reader hashes those files
    again. ``full_chain_check`` ignores the record and repeats the whole check.
    """
    from appsec_review.jobs.job_inference_security_review import stages
    run_root = Path(run_root).resolve()
    try:
        bound = accepted_handoff_binding(run_root, REVIEW_JOB, lookup=accepted_handoff)
    except ValueError as exc:
        raise IntegrityError(f"accepted {REVIEW_JOB} handoff cannot be verified: {exc}") from exc
    _require(bound is not None, f"an accepted {REVIEW_JOB} handoff is required")
    accepted, job_handoff_ref = bound
    job_handoff = accepted.handoff
    _require(job_handoff.get("job_id") == REVIEW_JOB, "accepted handoff belongs to a different job")
    outputs = job_handoff.get("outputs")
    raw_published = outputs.get("publication.publish_handoff") if isinstance(outputs, Mapping) else None
    has_normal_review_handoff = (
        isinstance(raw_published, Mapping)
        and raw_published.get("schema") == REVIEW_SCHEMA
        and not raw_published.get("degraded_after_retry_fault")
        and isinstance(raw_published.get("artifact"), Mapping)
    )
    if not has_normal_review_handoff and (
        job_handoff.get("degraded_after_retry_fault") is True
        or (
            isinstance(raw_published, Mapping)
            and raw_published.get("degraded_after_retry_fault") is True
            and raw_published.get("schema") in {DEGRADED_REVIEW_HANDOFF_SCHEMA, REVIEW_SCHEMA}
        )
    ):
        return _load_degraded_accepted_review(
            run_root,
            accepted,
            job_handoff_ref,
            include_decision_audit=include_decision_audit,
        )
    _require(isinstance(outputs, Mapping), "accepted review handoff has no unit outputs")
    published = _unit_output(outputs, "publication.publish_handoff")
    _require(published.get("schema") == REVIEW_SCHEMA, "accepted review handoff schema is unsupported")
    review_ref = _ref(published.get("artifact"), "review handoff")
    review = read_bound_json(run_root, review_ref)
    errors = schemas.errors("handoff", review)
    _require(not errors, f"review handoff does not satisfy its schema: {'; '.join(errors[:3])}")
    _require(review["schema"] == HANDOFF_SCHEMA, "review handoff schema is unsupported")
    _require(review["run_id"] == run_root.name, "accepted review belongs to another run")
    scope_ref = _ref(_unit_output(outputs, "scope.accept_manifest").get("artifact"), "accepted scope")
    scope = read_bound_json(run_root, scope_ref)
    _require(scope.get("manifest_sha256") == review["accepted_manifest_sha256"],
             "accepted manifest identity does not match the handoff")
    _require("package_manifest_sha256" in review and "coverage_matrix" in review,
             "review handoff lacks its package manifest or coverage matrix")
    _require(len(review["finding_packages"]) <= max_packages,
             f"{len(review['finding_packages'])} finding packages exceed the configured bound of {max_packages}")
    package_bindings = _verify_package_manifests(run_root, outputs, review)
    receipt_ref, ledger_ref, projection_ref, ledger, chain_record = _verify_ledger(run_root, outputs, review)
    from appsec_review.jobs.job_inference_security_review import chain_check
    chain_ref = _ref(review["attack_chain_manifest"], "attack chain manifest")
    chain_manifest = chain_check.confirm(run_root, ledger, chain_ref, schemas, review["run_id"],
                                         None if full_chain_check else chain_record,
                                         projection_sha256=review["projection_sha256"])
    active_chains = _active_chains_by_claim(ledger)

    coverage_ref = _ref(review["coverage_matrix"], "coverage matrix")
    coverage = read_bound_json(run_root, coverage_ref)
    _require(len(coverage["rows"]) == review["coverage_matrix"]["rows"], "coverage matrix row count changed")

    finding_root = PurePosixPath(review_ref["path"]).parent / "findings"
    score_root = PurePosixPath(_ref(_unit_output(outputs, "scoring.score_claims").get("artifact"),
                                    "score set")["path"]).parent / "scores"
    scores: dict[str, tuple[dict[str, str], Mapping[str, Any]]] = {}
    for item in review["score_packages"]:
        _require(item["score_id"] not in scores, "score package is listed twice")
        reference = {"path": (score_root / f"{item['score_id']}.json").as_posix(), "sha256": item["sha256"]}
        package = read_bound_json(run_root, reference)
        errors = schemas.errors("score-package", package)
        _require(not errors, f"score package does not satisfy its schema: {'; '.join(errors[:3])}")
        _require(package["score_id"] == item["score_id"], "score package identity does not match its file")
        _require(package["claim_id"] in ledger.claims, "score package names a claim absent from the ledger")
        scores[item["score_id"]] = (reference, package)

    findings: list[tuple[dict[str, str], Mapping[str, Any]]] = []
    for item in review["finding_packages"]:
        reference = {"path": (finding_root / f"{item['finding_package_id']}.json").as_posix(),
                     "sha256": item["sha256"]}
        package = read_bound_json(run_root, reference)
        errors = schemas.errors("finding-package", package)
        _require(not errors, f"finding package does not satisfy its schema: {'; '.join(errors[:3])}")
        _require(package["finding_package_id"] == item["finding_package_id"],
                 "finding package identity does not match its file")
        view = ledger.claims.get(package["claim_id"])
        _require(view is not None and view.claim.state.value == package["state"],
                 f"finding package state disagrees with the claim ledger: {package['finding_package_id']}")
        _require(package["provenance"] == {"run_manifest_sha256": review["accepted_manifest_sha256"],
                                           "ledger_head_sha256": review["ledger_head_sha256"]},
                 "finding package provenance does not match the handoff")
        _require(package["ship_block"]["policy_sha256"] == review["ship_block"]["policy_sha256"],
                 "finding package ship-block policy hash does not match the handoff")
        _require(package["attack_chains"] == active_chains.get(package["claim_id"], []), "finding chain memberships disagree with the ledger")
        _require(set(package["scores"]) <= set(scores), "finding package names a score package the handoff lacks")
        judged = package["judge_verdict"]
        recorded = {item.verdict_id: item for item in ledger.judge_verdicts.get(package["claim_id"], ())}
        _require(judged is None and not recorded or judged is not None and
                 {item["verdict_id"] for item in judged["judges"]} == set(recorded)
                 and all(recorded[item["verdict_id"]].verdict.value == item["verdict"] for item in judged["judges"]),
                 f"finding package judge verdict disagrees with the claim ledger: {package['finding_package_id']}")
        findings.append((reference, package))

    listed = {item["finding_package_id"]: item["sha256"] for item in review["finding_packages"]}
    _require(len(listed) == len(findings) and len({package["claim_id"] for _, package in findings}) == len(findings),
             "finding packages contain duplicate identities or claims")
    judge_cells = stages.judge_cells_by_claim(ledger)
    by_id = {package["finding_package_id"]: package for _reference, package in findings}
    for candidate in review["poc_candidates"]:
        _require(candidate["poc_basis"]["sha256"] == hashlib.sha256(
            canonical_json(candidate["poc_basis"]["brief"])).hexdigest(), "PoC candidate basis digest is invalid")
        reference = candidate["finding_package"]
        package = by_id.get(reference["finding_package_id"])
        _require(poc_candidate_agrees(candidate, package, listed.get(reference["finding_package_id"]),
                                     judge_cells=judge_cells.get(candidate["claim_id"], ())),
                 f"proof-of-concept candidate disagrees with its finding package: {candidate['claim_id']}")
    intake = {item["finding_package_id"]: item for item in review["remediation_intake"]}
    backlog = {item["finding_package_id"]: item for item in review["verification_backlog"]}
    digests = {item["finding_package_id"]: item["sha256"] for item in review["finding_packages"]}
    _require(not set(intake) & set(backlog) and set(intake) | set(backlog) == set(by_id),
             "remediation intake and verification backlog do not partition the finding packages")
    for table, state in ((intake, "confirmed"), (backlog, "supported")):
        for identity, row in table.items():
            package = by_id[identity]
            _require(package["state"] == state and row["sha256"] == digests[identity]
                and row["claim_id"] == package["claim_id"] and row["lane"] == package["lane"]
                and row["ship_block_status"] == package["ship_block"]["status"],
                f"handoff partition row disagrees with its finding package: {identity}")
    recount = ship_block.summarize({"lane": package["lane"], "status": package["ship_block"]["status"]}
                                   for package in by_id.values())
    _require(recount["by_status"] == review["ship_block"]["by_status"]
             and recount["by_lane"] == review["ship_block"]["by_lane"],
             "handoff ship-block counts do not match the finding packages")

    projected = [project_finding(reference, package, [project_score(*scores[score_id])
                                                      for score_id in sorted(package["scores"])])
                 for reference, package in sorted(findings, key=lambda row: row[1]["finding_package_id"])]
    extra_handoff_refs: list[dict[str, str]] = []
    status_rel = (accepted.handoff.get("resolving_paths") or {}).get("status")
    if isinstance(status_rel, str):
        resolved_status_path = (run_root / status_rel).resolve()
        if resolved_status_path.is_file():
            extra_handoff_refs.append(artifact_ref(run_root, resolved_status_path))
    if review.get("verifier_results") is not None:
        extra_handoff_refs.append(_ref(review["verifier_results"], "verifier results"))
    repeated_patterns: list[dict[str, Any]] = []
    raw_sast_acc = review.get("sast_alert_accounting")
    if (
        isinstance(raw_sast_acc, Mapping)
        and isinstance(raw_sast_acc.get("path"), str)
        and isinstance(raw_sast_acc.get("sha256"), str)
    ):
        sast_acc_ref = _ref(raw_sast_acc, "SAST alert accounting")
        repeated_patterns = [
            {"group_id": group["group_id"], "rule_id": group["rule_id"], "further_sites": group["further_sites"],
             "representatives": len(group["admitted_representatives"]),
             "same_pattern_claim_ids": group["same_pattern_claim_ids"]}
            for group in read_bound_json(run_root, sast_acc_ref).get("repeated_patterns") or ()]
        extra_handoff_refs.append(sast_acc_ref)
    bindings = {(item["path"], item["sha256"]) for item in (
        job_handoff_ref, *extra_handoff_refs, review_ref, receipt_ref, ledger_ref, projection_ref, coverage_ref,
        scope_ref, chain_ref, *(item["artifact"] for item in chain_manifest["items"]), *package_bindings,
        *review["shards"], *(reference for reference, _ in findings), *(reference for reference, _ in scores.values()))}
    accounting = review["accounting"]
    document = {
        "run_id": review["run_id"],
        "review": {"status": review["status"], "review_incomplete": accounting["review_incomplete"],
                   "accepted_manifest_sha256": review["accepted_manifest_sha256"],
                   "configuration_sha256": review["configuration_sha256"],
                   "ledger_head_sha256": review["ledger_head_sha256"],
                   "projection_sha256": review["projection_sha256"],
                   "ship_block_policy_sha256": review["ship_block"]["policy_sha256"],
                   "package_manifest_sha256": review["package_manifest_sha256"],
                   "lead_package_manifest_sha256": review["lead_package_manifest_sha256"]},
        "inputs": {"job_handoff": job_handoff_ref, "review_handoff": review_ref, "claim_ledger": ledger_ref,
                   "projection": projection_ref, "coverage_matrix": coverage_ref},
        "accounting": {key: accounting[key] for key in (
            "outcome", "review_incomplete", "incomplete_gap_ratio", "gap_ratio", "claims_total",
            "duplicate_proposals", "claims_by_state", "gaps_by_class")},
        "lanes": [{key: lane[key] for key in ("lane", "outcome", "gapped_cells", "gapped_packages", "cells_missing",
                                              "gap_ratio", "review_incomplete")}
                  for lane in accounting["lanes"]],
        "ship_block": {"policy": review["ship_block"]["policy"], "policy_sha256": review["ship_block"]["policy_sha256"],
                       "by_status": review["ship_block"]["by_status"], "by_lane": review["ship_block"]["by_lane"]},
        "verification": {"require_distinct_model_for_ship_blocking":
                         review["verification"]["require_distinct_model_for_ship_blocking"],
                         "distinct": review["verification"]["distinct"], "warning": review["verification"]["warning"]},
        "coverage": {"rows": len(coverage["rows"]), "summary": dict(coverage["summary"]),
                     "statement": coverage["statement"]},
        "partition": {"confirmed": sorted(intake), "supported": sorted(backlog)},
        "possible_duplicate_pairs": len(review.get("possible_duplicates", ())),
        "packages": projected,
        "gap_ids": list(review["gap_ids"]),
        "repeated_patterns": repeated_patterns,
        "bindings": [{"path": path, "sha256": digest} for path, digest in sorted(bindings)],
    }
    if not include_decision_audit:
        return VerifiedReview(document)
    audit_accepted = accepted
    if not (run_root / "data" / "jobs" / REVIEW_JOB / "latest.json").is_file():
        admitted_by_path: dict[str, dict[str, Any]] = {
            str(ref["path"]): dict(ref)
            for ref in job_handoff.get("artifacts", ())
            if isinstance(ref, Mapping) and isinstance(ref.get("path"), str) and isinstance(ref.get("sha256"), str)
        }
        extra_candidates = (
            published.get("audit_metadata_artifact"),
            *published.get("audit_artifacts", ()),
            *published.get("audit_source_artifacts", ()),
            *review.get("shards", ()),
        )
        for candidate in extra_candidates:
            if isinstance(candidate, Mapping) and isinstance(candidate.get("path"), str) and isinstance(candidate.get("sha256"), str):
                admitted_by_path.setdefault(
                    candidate["path"],
                    {"path": candidate["path"], "sha256": candidate["sha256"]},
                )
        audit_accepted = AcceptedHandoff(
            job_id=accepted.job_id,
            handoff={**dict(job_handoff), "artifacts": list(admitted_by_path.values())},
            sha256=accepted.sha256,
            path=accepted.path,
        )
    audit = verify_decision_audit(
        run_root, accepted=audit_accepted, published=published, review=review, scope=scope,
        projection=ledger.to_json(), projection_ref=projection_ref, findings=findings, hunter_cell=hunter_cell)
    # Gate projections may discard the typed sidecar, but never its certified byte bindings.
    bindings.update((row.path, row.sha256) for row in audit.reads)
    document["bindings"] = [{"path": path, "sha256": digest} for path, digest in sorted(bindings)]
    return VerifiedReview(document, audit)


def read_job_outputs(run_root: Path, handoff_ref: Mapping[str, Any]) -> Mapping[str, Any]:
    """Read unit ``outputs`` from either legacy ``handoff.json`` or modern ``status.json`` + ``result.json``."""
    doc = read_bound_json(run_root, handoff_ref)
    if isinstance(doc.get("outputs"), Mapping):
        return doc["outputs"]
    status_path = resolve_bound(run_root, handoff_ref)
    result_path = status_path.parent / "result.json"
    if result_path.is_file():
        result_doc = read_bound_json(run_root, artifact_ref(run_root, result_path))
        if isinstance(result_doc.get("outputs"), Mapping):
            return result_doc["outputs"]
    accepted = accepted_handoff(run_root, str(doc.get("job_id") or REVIEW_JOB))
    if accepted is not None and isinstance(accepted.handoff.get("outputs"), Mapping):
        return accepted.handoff["outputs"]
    raise IntegrityError(f"job handoff at {handoff_ref.get('path')} has no unit outputs")


__all__ = [
    "AUDIT_SOURCE_ARTIFACTS",
    "DEGRADED_REVIEW_HANDOFF_SCHEMA",
    "REVIEW_JOB",
    "SOURCE_CONTEXT_ARTIFACTS",
    "VerifiedReview",
    "accepted_handoff_binding",
    "accepted_handoff_digests",
    "dedup_artifacts",
    "is_degraded_review_document",
    "load_accepted_review",
    "open_source_context_core",
    "poc_candidate_agrees",
    "project_finding",
    "project_score",
    "read_job_outputs",
]


FINDING_PROJECTION_KEYS: tuple[str, ...] = (
    "finding_package_id",
    "sha256",
    "path",
    "claim_id",
    "adjudication_id",
    "lane",
    "state",
    "label",
    "title",
    "ship_block",
    "independence",
    "judge_verdict",
    "verification_review_id",
    "direct_evidence",
    "analyst_assessed_evidence",
    "missing_predicates",
    "gap_ids",
    "scores",
    "poc",
    "attack_chains",
)


def merge_promoted_club_into_verified_review(
    run_root: Path,
    verified_doc: Mapping[str, Any],
    *,
    max_packages: int | None = None,
) -> dict[str, Any]:
    """Deterministically merge novel promoted Independent Club findings into a ``VerifiedReview`` document."""
    from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
        load_promoted_club_findings,
    )

    promoted = load_promoted_club_findings(run_root)
    base = dict(verified_doc)
    if not promoted.findings:
        return base
    existing_fids = {str(row["finding_package_id"]) for row in base["packages"]}
    existing_cids = {str(row["claim_id"]) for row in base["packages"]}
    novel_projections: list[dict[str, Any]] = []
    for f_id in sorted(promoted.findings):
        raw = promoted.findings[f_id]
        cid = str(raw.get("claim_id") or "")
        st = str(raw.get("state") or "")
        if f_id in existing_fids or cid in existing_cids or st not in {"confirmed", "supported"}:
            continue
        existing_fids.add(f_id)
        existing_cids.add(cid)
        novel_projections.append({k: raw[k] for k in FINDING_PROJECTION_KEYS})
    if not novel_projections:
        return base
    merged_packages = sorted(
        [*base["packages"], *novel_projections],
        key=lambda row: str(row["finding_package_id"]),
    )
    if max_packages is not None and len(merged_packages) > max_packages:
        raise IntegrityError("accepted finding packages plus promoted club findings exceed max_packages")
    base["packages"] = merged_packages
    if isinstance(base.get("ship_block"), Mapping):
        recounted_sb = ship_block.summarize(
            {
                "lane": str(pkg["lane"]),
                "status": str((pkg.get("ship_block") or {}).get("status")),
            }
            for pkg in merged_packages
        )
        base["ship_block"] = {
            **dict(base["ship_block"]),
            "by_status": recounted_sb["by_status"],
            "by_lane": recounted_sb["by_lane"],
        }
    partition = {
        "confirmed": sorted({
            *base["partition"]["confirmed"],
            *(p["finding_package_id"] for p in novel_projections if p["state"] == "confirmed"),
        }),
        "supported": sorted({
            *base["partition"]["supported"],
            *(p["finding_package_id"] for p in novel_projections if p["state"] == "supported"),
        }),
    }
    base["partition"] = partition
    existing_bindings = list(base.get("bindings", ()))
    seen_bindings = {(str(b["path"]), str(b["sha256"])) for b in existing_bindings}
    extra_bindings: list[tuple[str, str]] = []
    for p in novel_projections:
        pair = (str(p["path"]), str(p["sha256"]))
        if pair not in seen_bindings:
            seen_bindings.add(pair)
            extra_bindings.append(pair)
    for s_ref in promoted.score_refs:
        spair = (str(s_ref["path"]), str(s_ref["sha256"]))
        if spair not in seen_bindings:
            seen_bindings.add(spair)
            extra_bindings.append(spair)
    if promoted.manifest_ref is not None:
        mpair = (str(promoted.manifest_ref["path"]), str(promoted.manifest_ref["sha256"]))
        if mpair not in seen_bindings:
            seen_bindings.add(mpair)
            extra_bindings.append(mpair)
    if extra_bindings:
        base["bindings"] = [
            *existing_bindings,
            *({"path": path_s, "sha256": sha_s} for path_s, sha_s in sorted(extra_bindings)),
        ]
    return base
