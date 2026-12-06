"""Small accepted-review producer chain for remediation admission units.

Scanner observations, proposed model claims and finite verifier outcomes are synthetic inputs.
Scope/package assembly, R5 adjudication, ledger projection, findings, accounting and acceptance
are production code. No JobRunner, live model, target build or acceptance-tier test is executed.
"""
from dataclasses import asdict
import json
from pathlib import Path
from typing import Any

from appsec_review.config.remediation import RemediationBounds
from appsec_review.indexing.store import accepted_handoff, as_identity
from appsec_review.jobs.accepted_review import REVIEW_SCHEMA
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.job_inference_security_review import stages
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_remediation_planning.inputs import load_review
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationRecord,
    RelationKind as IndexRelationKind, RetrievalCore, SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.review.accounting import exact_accounting
from appsec_review.review.identity import make_id
from appsec_review.review.ledger import LedgerWriter, project
from appsec_review.review.models import (
    Admissibility, CellRecord, CellStatus, Claim, EvidenceRelation, Lane, Predicate, RelationKind,
    Role, SecurityPredicate,
)
from appsec_review.review.obligations import required_predicates_for
from appsec_review.review.packages import PackageSettings, assemble_packages, publish_packages
from appsec_review.review.scope import accept_manifest
from appsec_review.runtime.artifacts import (
    GapStreamWriter, flip_current_symlink, write_instance_status, write_run_metadata,
)
from appsec_review.storage import atomic_json, file_sha256
from tests.review.test_prompt_competence import Corpus, ROOT, SETTINGS


def _publish_instance(
    root: Path,
    job_id: str,
    *,
    target_snapshot: str,
    outputs: dict[str, Any],
    resolved_config_sha256: str = "",
    instance: str = "default",
    attempt_id: str = "attempt_0001",
) -> Path:
    instance_dir = root / "jobs" / job_id / instance
    attempt_dir = instance_dir / attempt_id
    (attempt_dir / "out").mkdir(parents=True, exist_ok=True)
    atomic_json(attempt_dir / "claim.json", {
        "schema": "appsec-review/attempt-claim/2",
        "run_id": root.name,
        "job_id": job_id,
        "instance": instance,
        "attempt_id": attempt_id,
        "attempt_path": attempt_dir.relative_to(root).as_posix(),
        "source_fingerprint": target_snapshot,
        "evidence_target_snapshot": target_snapshot,
        "resolved_config_sha256": resolved_config_sha256,
        "job_config_sha256": "0" * 64,
        "upstream_attempts": {},
    })
    GapStreamWriter(attempt_dir / "gaps.jsonl", job_id=job_id).close()
    atomic_json(attempt_dir / "result.json", {"schema": "appsec-review/unit-execution/2", "status": "SUCCEEDED", "outputs": outputs})
    write_instance_status(
        attempt_dir,
        run_id=root.name,
        job_id=job_id,
        instance=instance,
        attempt_id=attempt_id,
        terminal_status="SUCCEEDED",
        source_fingerprint=target_snapshot,
        job_config_sha256="0" * 64,
        resolved_config_sha256=resolved_config_sha256,
        started_at="2026-01-01T00:00:00Z",
        completed_at="2026-01-01T00:00:01Z",
        duration_ms=1000,
    )
    flip_current_symlink(instance_dir, attempt_id)
    return attempt_dir


def _observation_manifest(corpus: Corpus) -> tuple[Path, str]:
    core, root = corpus.core, corpus.core.run_root
    source = core.find(identity=corpus.labels["S1"], limit=1)["results"][0]["location"]
    source_file = core.find(kind="source_file", name=source["path"], limit=1)["results"][0]["identity"]
    snapshot = core.manifest["target_snapshot"]
    config_path = root / "data" / "configuration" / "resolved.json"
    config_sha = file_sha256(config_path) if config_path.is_file() else "0" * 64
    if not (root / "run.json").is_file():
        write_run_metadata(
            root,
            run_id=root.name,
            target_sha=snapshot,
            resolved_config_sha256=config_sha,
            profile="fixture",
            target_root=str(core.target_root) if core.target_root else None,
        )
    fingerprint = index_fingerprint(
        name="observations", target_snapshot=snapshot,
        producer_artifacts=[{"sha256": source["file_sha256"]}],
        tool_identity={"tool": "f08-synthetic-scanner", "version": "1"},
        parser_identity="f08-observation/1", normalizer_identity="retrieval/2", mapping_identity="exact-source/1")
    evidence_attempt = root / "jobs" / "job_evidence_collection" / "default" / "attempt_0001"
    path = evidence_attempt / "out" / "static_tool_observations" / f"{fingerprint}.sqlite"
    builder = IndexBuilder(path, name="observations", fingerprint=fingerprint, target_snapshot=snapshot)
    observation = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, snapshot, {"case": "f08-native"})
    text = (core.target_root / source["path"]).read_text()
    lines = text.splitlines(keepends=True)
    start = len("".join(lines[:2]).encode())
    location = SourceLocation(
        snapshot, source["path"], source["file_sha256"], start, start + len(lines[2].encode()),
        3, 3, 1, len(lines[2].rstrip()) + 1, {"producer": "f08-synthetic-scanner"}, "fixture-exact", 1.0)
    builder.add_entity(EntityRecord(
        observation, "f08-copy", "f08-copy", "Synthetic unchecked destination copy",
        {"tool_id": "tool-semgrep", "native_rule_id": "f08-copy", "category": "source_sast",
         "native_severity": "HIGH", "message": "Synthetic unchecked destination copy",
         "rule_mapping": {"cwe": ["CWE-787"]}, "language": "C"}, location))
    builder.add_relation(RelationRecord(IndexRelationKind.OBSERVED_AT, observation.value, source_file, True, 1.0))
    builder.add_coverage("source_sast", "complete")
    digest = builder.build()
    shard = IndexIdentity(
        "observations", "appsec-review/retrieval-index/2", digest, fingerprint,
        path.relative_to(root).as_posix(),
        {"job": "job_evidence_collection", "producer": "tool-semgrep"}, ())
    producer_manifest = evidence_attempt / "out" / "static_tool_evidence" / "evidence-manifest.json"
    write_manifest(
        producer_manifest, run_id=root.name, target_snapshot=snapshot, target_root=str(core.target_root) if core.target_root else None,
        indexes=[shard])
    _publish_instance(
        root,
        "job_evidence_collection",
        target_snapshot=snapshot,
        resolved_config_sha256=config_sha,
        outputs={"evidence_publication.assemble_manifest": {
            "index_manifest": artifact_ref(root, producer_manifest),
            "index_identity": asdict(shard),
        }},
    )
    indexing_attempt = root / "jobs" / "job_review_data_indexing" / "default" / "attempt_0001"
    manifest = indexing_attempt / "out" / "index_manifest" / "remediation-corpus.json"
    indexes = [*(as_identity(row) for row in core.manifest["indexes"]), shard]
    write_manifest(
        manifest, run_id=root.name, target_snapshot=snapshot, target_root=str(core.target_root) if core.target_root else None,
        indexes=indexes)
    alias_manifest = indexing_attempt / "out" / "accepted_index_manifest" / "remediation-corpus.json"
    write_manifest(
        alias_manifest, run_id=root.name, target_snapshot=snapshot, target_root=str(core.target_root) if core.target_root else None,
        indexes=indexes)
    reference = artifact_ref(root, manifest)
    _publish_instance(
        root,
        "job_review_data_indexing",
        target_snapshot=snapshot,
        resolved_config_sha256=config_sha,
        outputs={"acceptance.publish_handoff": {"index_manifest": reference}},
    )
    indexing_accepted = accepted_handoff(root, "job_review_data_indexing")
    assert indexing_accepted is not None
    atomic_json(root / "data" / "indices" / "accepted.json", {
        "schema": "appsec-review/accepted-index-set/1", "run_id": root.name,
        "handoff_path": indexing_accepted.path, "handoff_sha256": indexing_accepted.sha256,
        "manifest_path": reference["path"], "manifest_sha256": reference["sha256"]})
    corpus.core = RetrievalCore(
        root.parent, root.name, manifest_path=manifest, manifest_sha256=reference["sha256"])
    return manifest, reference["sha256"]


def publish_review(corpus: Corpus, bounds: RemediationBounds, *,
                   independent: bool = True, candidates: int = 1) -> dict[str, Any]:
    manifest_path, manifest_sha256 = _observation_manifest(corpus)
    root = corpus.core.run_root
    attempt_dir = root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    out_dir = attempt_dir / "out"
    schemas = SchemaSet(ROOT / SCHEMA_DIRECTORY)
    scope = accept_manifest(root, manifest_path=manifest_path, manifest_sha256=manifest_sha256)
    assembly = assemble_packages(scope, PackageSettings(hunt_max_units=0))
    manifest = publish_packages(assembly, out_dir / "review_packages" / "packages")
    [package] = [item for item in assembly.packages if item.kind == "finding_lead"]
    outputs = {}

    def publish(artifact_name: str, relative_name: str, document: Any) -> dict[str, str]:
        path = out_dir / artifact_name / relative_name
        atomic_json(path, document)
        return artifact_ref(root, path)

    outputs["scope.accept_manifest"] = {"artifact": publish("accepted_scope", "scope.json", {
        "manifest_path": scope.manifest_path.relative_to(root).as_posix(),
        "manifest_sha256": scope.manifest_sha256})}
    for lane in ("lead", "hunt"):
        outputs[f"packages.assemble_{lane}_packages"] = {"artifact": publish(
            "review_packages", f"{lane}-packages.json", {
                "package_manifest": artifact_ref(root, manifest),
                "package_manifest_content_sha256": assembly.manifest["content_sha256"],
                "packages": [artifact_ref(root, manifest.parent / "packages" / f"{item.package_id}.json")
                             for item in assembly.packages if item.lane == lane]})}

    ledger_root = out_dir / "claim_ledger"
    writer = LedgerWriter(ledger_root / "model-events.jsonl", "lead_review.teams")
    for gap in scope.gaps:
        writer.record_gap(gap.to_gap())
    metadata = {"independence": {}, "verifier_gaps": {}, "scope_entities": {}}
    expected_cells = {}
    sources = tuple(corpus.labels.values())
    for number in range(candidates):
        claim_id = make_id("claim", 1, {"affected": sources, "fixture_candidate": number})
        cell_ids = {role: make_id("cell", 1, {"claim": claim_id, "role": role.value}) for role in (
            Role.RED_TEAM_ANALYST, Role.INDEPENDENT_VERIFIER)}
        claim = Claim(
            claim_id, Lane.LEAD, package.package_id, sources, "CWE-787", SecurityPredicate.MEMORY_CORRUPTION,
            ("attacker_controls_request_field",), "Synthetic destination copy violates its capacity.",
            origin_cell_ids=(cell_ids[Role.RED_TEAM_ANALYST],))
        writer.propose_claim(claim)
        for role, cell_id in cell_ids.items():
            request = {"synthetic": True, "role": role.value, "claim_id": claim_id}
            receipt = publish("review_cells", f"cells/{cell_id}.json", request)
            writer.cell_terminal(CellRecord(
                cell_id, Lane.LEAD, package.package_id, role, "memory_safety_native", "cpp_native_service",
                "blind_verifier" if role is Role.INDEPENDENT_VERIFIER else "lead_red_preconditions",
                claim_id, CellStatus.SUCCEEDED, 1, (), receipt["sha256"]))
            expected_cells[cell_id] = Lane.LEAD
        for predicate in sorted(required_predicates_for(claim), key=lambda item: item.value):
            identity = corpus.labels["S2" if predicate is Predicate.ATTACKER_INPUT_CONTROL else "S1"]
            excerpt = corpus.core.read_excerpt(identity=identity, context_lines=0)
            reference = publish("review_cells", f"evidence/{claim_id}-{predicate.value}.json", excerpt)
            location = corpus.core.find(identity=identity, limit=1)["results"][0]["location"]
            writer.add_relation(EvidenceRelation(
                make_id("evidence_relation", 1, {"claim": claim_id, "predicate": predicate.value}),
                claim_id, predicate, RelationKind.SUPPORTS, identity, "source_span", Admissibility.DIRECT,
                "default", location["file_sha256"],
                f"{location['path']}:{location['start_line']}-{location['end_line']}", True,
                cell_ids[Role.INDEPENDENT_VERIFIER], reference["sha256"]))
        metadata["independence"][claim_id] = [{
            "independent": independent, "review_id": make_id("review", 1, {"claim": claim_id}),
            "provider_distinct": False, "verifier_model_distinct": False}]
        metadata["scope_entities"][claim_id] = sources
    writer.seal()
    initial = stages.merge_verified([writer.path])
    decision_path = ledger_root / "adjudications.jsonl"
    decisions = stages.apply_policy(metadata, project(initial.events), decision_path, "adjudicate.apply_policy")
    merged = stages.merge_verified([writer.path, decision_path])
    projection = project(merged.events)
    stages.write_ledger(merged, projection, ledger_root / "ledger")
    outputs["publication.publish_claim_ledger"] = {"artifact": artifact_ref(root, ledger_root / "ledger/ledger-head.json")}
    findings_dir = out_dir / "scores_and_findings" / "findings"
    findings = stages.finding_packages(
        projection, decisions["adjudications"], metadata, (), manifest_sha256=scope.manifest_sha256,
        out_dir=findings_dir, schemas=schemas)
    outputs["scoring.score_claims"] = {"artifact": publish("scores_and_findings", "scores/score-set.json", {"scores": []})}
    coverage = stages.coverage_matrix({}, assembly.manifest["units"])
    coverage_ref = {**publish("scores_and_findings", "coverage.json", coverage), "rows": len(coverage["rows"])}
    chains = publish("attack_chains", "chains.json", {
        "schema": "appsec-review/attack-chain-manifest/1", "run_id": root.name, "items": [], "gaps": [],
        "accounting": dict.fromkeys(("proposed", "admitted", "assessed", "capped", "rejected", "deduplicated",
                                    "seeds_received", "seeds_rejected"), 0),
        "exploration": {"expanded": 0, "limit": 1, "frontier": [], "frontier_truncated": False}})
    finding = json.loads((findings_dir / findings[0]["file"]).read_text())
    accounting = exact_accounting(projection, expected_cells, {package.package_id: Lane.LEAD},
                                  incomplete_gap_ratio=SETTINGS.lanes.incomplete_gap_ratio)
    config_sha = file_sha256(root / "data/configuration/resolved.json")
    handoff = stages.build_handoff(
        run_id=root.name, manifest_sha256=scope.manifest_sha256,
        configuration_sha256=config_sha,
        projection=projection, accounting=accounting,
        shards=stages.shard_records(root, [writer.path, decision_path]), findings=findings, scores=(),
        package_manifest_sha256=assembly.manifest["content_sha256"],
        lead_package_manifest_sha256=assembly.manifest["content_sha256"], coverage=coverage_ref,
        possible=(), schemas=schemas, ship_block_policy_sha256=finding["ship_block"]["policy_sha256"],
        verification=SETTINGS.verifier_distinctness(), attack_chain_manifest=chains)
    outputs["publication.publish_handoff"] = {
        "schema": REVIEW_SCHEMA, "artifact": publish("scores_and_findings", "review-handoff.json", handoff)}
    _publish_instance(
        root,
        "job_inference_security_review",
        target_snapshot=scope.target_snapshot,
        resolved_config_sha256=config_sha,
        outputs=outputs,
    )
    return load_review(root, ROOT, bounds)
