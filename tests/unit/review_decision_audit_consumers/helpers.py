from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import tomllib
from typing import Any

from appsec_review.config.inference_review import DecisionAuditSettings
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.review.decision_audit import contracts as c
from appsec_review.review.decision_audit.metadata import POLICY_VERSION, build_publication
from appsec_review.review.decision_audit.reader import REVIEW_JOB, expected_origin, verify_decision_audit
from appsec_review.review.models import Admissibility, CellStatus, Predicate, RelationKind, Role
from appsec_review.runtime.artifacts import (
    GapStreamWriter, flip_current_symlink, write_instance_status, write_run_metadata,
)
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def link(value: str | None = None) -> c.Link:
    return c.Link(value, None if value else c.AbsenceReason.NOT_APPLICABLE)


def check(value: bool | None) -> c.Check:
    return c.Check(value, None if value is not None else c.AbsenceReason.LEGACY_UNRECORDED)


def _remap_attempt_step_path(attempt: str, name: str) -> str:
    prefix = f"{attempt}/steps/"
    if not name.startswith(prefix):
        return name
    rest = name[len(prefix):]
    if rest.startswith("scope/"):
        return f"{attempt}/out/accepted_scope/{rest[len('scope/'):]}"
    if rest.startswith("packages/"):
        return f"{attempt}/out/review_packages/{rest[len('packages/'):]}"
    if rest.startswith("lead_review/"):
        return f"{attempt}/out/review_cells/lead_review/{rest[len('lead_review/'):]}"
    if rest.startswith("hunt_review/"):
        return f"{attempt}/out/review_cells/hunt_review/{rest[len('hunt_review/'):]}"
    if rest.startswith("publication/ledger/"):
        return f"{attempt}/out/claim_ledger/ledger/{rest[len('publication/ledger/'):]}"
    if rest.startswith("adjudicate/"):
        return f"{attempt}/out/claim_ledger/adjudicate/{rest[len('adjudicate/'):]}"
    if rest.startswith("publication/handoff/"):
        return f"{attempt}/out/scores_and_findings/handoff/{rest[len('publication/handoff/'):]}"
    if rest.startswith("scoring/"):
        return f"{attempt}/out/scores_and_findings/scoring/{rest[len('scoring/'):]}"
    return f"{attempt}/out/accepted_scope/{rest}"


class Fixture:
    """Tiny immutable files and a real common accepted envelope; never executes a job."""

    def __init__(self, base: Path, *, settings: DecisionAuditSettings | None = None, receipt_changes=None,
                 scores=False, chain_cell=False, cell_package="package-1", proposal=False, proposal_count=1,
                 discovery_results=None, capture_items=None, other_claim=False, discovery_status="succeeded",
                 qualification_cell="blue-1", second_proposal_package="original-red-2", config_padding_bytes=0,
                 attempt_scoped_cells=False, hunter_record=None):
        self.root = base.resolve() / "run-1"
        self.attempt = f"jobs/{REVIEW_JOB}/default/attempt_0001"
        cells_root = f"{self.attempt}/cells" if attempt_scoped_cells else f"data/jobs/{REVIEW_JOB}/cells"
        self.audit_root = f"{self.attempt}/out/review_decision_audit"
        self.settings = settings or DecisionAuditSettings(enabled=True)
        self.artifacts: dict[str, dict[str, Any]] = {}
        self.declare_audit = True
        self.config = {"jobs": {REVIEW_JOB: {"settings": {"decision_audit": asdict(self.settings)},
                                          "steps": {}, "workers": 1, "name": REVIEW_JOB}}}
        self.config["build_capture"] = tomllib.loads(
            (Path(__file__).resolve().parents[3] / "appsec-review.toml").read_text())["build_capture"]
        if config_padding_bytes:
            self.config["fixture_padding"] = "x" * config_padding_bytes
        config_ref = self.write("data/configuration/resolved.json", self.config, pin=False)
        self.write("data/configuration/manifest.json", {"resolved_sha256": config_ref["sha256"]}, pin=False)
        write_run_metadata(
            self.root,
            run_id=self.root.name,
            target_sha="target-1",
            resolved_config_sha256=config_ref["sha256"],
            profile="fixture",
            target_root=str(self.root / "target"),
        )
        self.policy = {"version": POLICY_VERSION, "settings": asdict(self.settings),
                       "sha256": digest(canonical_json({"version": POLICY_VERSION,
                                                       "settings": asdict(self.settings)}).decode())}
        self.manifest_ref = self.write(
            "jobs/job_review_data_indexing/default/attempt_0001/out/index_manifest/accepted.json",
            {"run_id": self.root.name, "target_snapshot": "target-1", "indexes": []},
            pin=False,
        )
        self.scope = {"run_id": self.root.name, "target_snapshot": "target-1",
                      "manifest_path": self.manifest_ref["path"], "manifest_sha256": self.manifest_ref["sha256"],
                      "shards": []}
        self.scope_ref = self.write(f"{self.attempt}/out/accepted_scope/scope.json", self.scope)
        self.claim = {"claim_id": "claim-1", "package_id": "package-1", "state": "confirmed",
                      "statement": "accepted synthetic statement", "weakness_cwe": "CWE-20",
                      "security_predicate": "memory_corruption", "preconditions": [], "state_history": []}
        self.receipt_ref = self.write(f"{cells_root}/cell-1/attempt-1.json", {
            "schema": "appsec-review/cell-attempt-receipt/1", "cell_id": "cell-1", "attempt": 1,
            "status": "succeeded", "seen_identities": ["entity-support"],
            "result": {"raw_private_payload": "DO_NOT_COPY_PRIVATE_WORKER_DICTIONARY"}, **(receipt_changes or {})},
            pin=False)
        cells = {"cell-1": Role.INDEPENDENT_VERIFIER, "judge-1": Role.ADJUDICATION_JUDGE,
                 "blue-1": Role.BLUE_TEAM_REFUTER}
        if chain_cell:
            cells["chain-1"] = Role.INDEPENDENT_VERIFIER
        if proposal:
            cells["red-1"] = Role.RED_TEAM_ANALYST
            if proposal_count == 2:
                cells["red-2"] = Role.RED_TEAM_ANALYST
        self.projection = {"schema": "appsec-review/claim-projection/1", "ledger_head_sha256": digest("ledger"),
                           "claims": [self.claim], "relations": {"claim-1": []},
                           "cells": {key: [{"cell_id": key, "claim_id": "claim-1", "package_id": "package-1",
                                            "role": role.value, "receipt_sha256": None, "attempts": 1,
                                            "status": "succeeded"}] for key, role in cells.items()},
                           "judge_verdicts": {"claim-1": [{"verdict_id": "judge-verdict-1", "verdict": "blue_correct"}]}}
        if other_claim:
            self.projection["claims"].append({**self.claim, "claim_id": "claim-2",
                                               "package_id": "package-2", "state": "proposed"})
            self.projection["relations"]["claim-2"] = []
        if chain_cell:
            self.projection["cells"]["chain-1"][0].update(claim_id=None, package_id="chain-package")
        if proposal:
            self.proposal_receipt = self.write(f"{cells_root}/red-1/attempt-1.json", {
                "schema": "appsec-review/cell-attempt-receipt/1", "cell_id": "red-1", "attempt": 1,
                "status": discovery_status, "seen_identities": [],
                "result": discovery_results[0] if discovery_results is not None else {
                    "proposals": [{"local_id": "p1"}], "raw_private_payload": "ORIGINAL_PRIVATE_PROPOSAL"}},
                pin=False)
            self.projection["cells"]["red-1"][0].update(
                claim_id=None, package_id="original-red-package", receipt_sha256=self.proposal_receipt["sha256"],
                status=discovery_status)
            if proposal_count == 2:
                self.second_proposal_receipt = self.write(f"{cells_root}/red-2/attempt-1.json", {
                    "schema": "appsec-review/cell-attempt-receipt/1", "cell_id": "red-2", "attempt": 1,
                    "status": "succeeded", "seen_identities": [],
                    "result": discovery_results[1] if discovery_results is not None else {"proposals": [{"local_id": "p1"}]}},
                    pin=False)
                self.projection["cells"]["red-2"][0].update(claim_id=None, package_id=second_proposal_package,
                    receipt_sha256=self.second_proposal_receipt["sha256"])
        self.projection["cells"]["cell-1"][0]["receipt_sha256"] = self.receipt_ref["sha256"]
        self.projection["cells"]["cell-1"][0]["package_id"] = cell_package
        for identity, cell, kind in (("support", "cell-1", RelationKind.SUPPORTS),
                                      ("dissent", "judge-1", RelationKind.CONTRADICTS),
                                      ("qualification", qualification_cell, RelationKind.QUALIFIES)):
            self.projection["relations"]["claim-1"].append({
                "relation_id": identity, "claim_id": "claim-1", "predicate": Predicate.AFFECTED_CONSTRUCT.value,
                "kind": kind.value, "producing_cell_id": cell, "admissibility": "direct", "complete": True,
                "entity_id": "entity-" + identity, "entity_kind": "source_file", "content_sha256": digest(identity),
                "retrieval_receipt_sha256": self.receipt_ref["sha256"] if identity == "support"
                else digest("receipt-" + identity), "locator": f"example/{identity}.c:1",
                "shard_id": "default"})
        if hunter_record is not None:
            from appsec_review.review.ledger import cell_json
            self.projection["cells"][hunter_record.cell_id] = [cell_json(hunter_record)]
        self.projection_ref = self.write(
            f"{self.attempt}/out/claim_ledger/ledger/projection.json", self.projection)
        self.adjudications = {"adjudications": [{
            "adjudication_id": "adjudication-1", "claim_id": "claim-1", "state": "confirmed",
            "deciding_row": c.DecidingRow.CONFIRMED.value,
            "counted_relation_ids": ["support"], "predicates": [{"predicate": Predicate.AFFECTED_CONSTRUCT.value,
                                                               "required": True}]}]}
        self.adjudication_ref = self.write(
            f"{self.attempt}/out/claim_ledger/adjudicate/decisions.json", self.adjudications)
        self.scoring_ref = self.write(
            f"{self.attempt}/out/scores_and_findings/scoring/scores.json",
            {"scores": [{"score_id": "score-1", "claim_id": "claim-1"}] if scores else []})
        self.finding = {"claim_id": "claim-1", "finding_package_id": "finding-1", "adjudication_id": "adjudication-1",
                        "state": "confirmed", "scores": ["score-1"] if scores else [], "missing_predicates": [],
                        "direct_evidence": ["support"],
                        "analyst_assessed_evidence": [], "gap_ids": [], "title": "Synthetic finding", "lane": "lead",
                        "ship_block": {"policy": "ship-block-policy/1", "status": "not_ship_blocking",
                                       "technical_severity": "medium"}}
        self.finding_ref = self.write(
            f"{self.attempt}/out/scores_and_findings/handoff/findings/finding-1.json", self.finding)
        self.review = {"run_id": self.root.name, "accepted_manifest_sha256": self.scope["manifest_sha256"],
                       "configuration_sha256": digest("semantic-settings"), "ledger_head_sha256": digest("ledger"),
                       "projection_sha256": digest(canonical_json(self.projection).decode()),
                       "package_manifest_sha256": digest("packages"), "lead_package_manifest_sha256": digest("leads")}
        self.review_ref = self.write(
            f"{self.attempt}/out/scores_and_findings/handoff/review.json", self.review)
        self.published = {"schema": "appsec-review/inference-security-review/1", "artifact": self.review_ref}
        self.outputs = {"publication.publish_handoff": self.published,
                        "scope.accept_manifest": {"artifact": self.scope_ref},
                        "scoring.score_claims": {"artifact": self.scoring_ref},
                        "adjudicate.apply_policy": {"artifact": self.adjudication_ref}}
        self.independence = {"verifier_cell_id": "cell-1", "independent": False,
                             "provider_distinct": False, "verifier_model_distinct": False, "status": "succeeded"}
        self.lane = {"independence": {"claim-1": [self.independence]}}
        if proposal:
            self.capture = {"package_id": "original-red-package", "cell_id": "red-1", "round": 1,
                            "proposal_ref": "p1", "claim_id": "claim-1", "decision": "admitted", "reason": None,
                            "receipt_sha256": self.proposal_receipt["sha256"]}
            self.lane["proposal_audit"] = {"schema": "appsec-review/proposal-membership-capture/1",
                                           "items": [self.capture]}
            if proposal_count == 2:
                self.lane["proposal_audit"]["items"].append({
                    **self.capture, "cell_id": "red-2", "package_id": second_proposal_package,
                    "receipt_sha256": self.second_proposal_receipt["sha256"]})
            if capture_items is not None:
                captures = []
                for item in capture_items:
                    cell = self.projection["cells"][item["cell_id"]][0]
                    captures.append({**self.capture, **item, "package_id": cell["package_id"],
                                     "receipt_sha256": cell["receipt_sha256"]})
                self.lane["proposal_audit"]["items"] = captures
        self.lane_ref = self.write(f"{self.attempt}/out/review_cells/lead_review/lane.json", self.lane)
        self.outputs["lead_review.teams"] = {"artifact": self.lane_ref}
        origin_anchor = {"run_id": self.root.name, "attempt_id": "attempt_0001", "target_snapshot": "target-1",
                         "resolved_config_sha256": file_sha256(self.root / "data/configuration/resolved.json")}
        self.origin = expected_origin(handoff=origin_anchor, published=self.published,
                                      review=self.review, scope=self.scope, policy=self.policy)
        self.subject = c.Subject(link(), link(), link("claim-1"), link("adjudication-1"),
                                 link("finding-1"), link(cell_package), link(), link(), link(),
                                 link("cell-1"), c.Round(1, None))
        future = c.OptionalSources((), c.AbsenceReason.NOT_COMMISSIONED)
        self.context = c.Context(self.origin, self.subject, (self.source(self.projection_ref, "claim-1"),),
                                 (), (), (), c.FutureReferences(future, future, future),
                                 c.Explanation('A redacted "literal-secret" explanation.', None, link()), ())
        self.relations = tuple(c.RelationRef(
            row["relation_id"], "claim-1", Predicate(row["predicate"]), RelationKind(row["kind"]),
            row["producing_cell_id"], cells[row["producing_cell_id"]], Admissibility.DIRECT,
            row["relation_id"] == "support", None if row["relation_id"] == "support" else
            c.NoncountedReason.JUDGE_NONDECIDING if row["relation_id"] == "dissent" else c.NoncountedReason.QUALIFYING,
            self.source(self.projection_ref, row["relation_id"])) for row in self.projection["relations"]["claim-1"])
        self.decision = c.DecisionRecord(
            replace(self.context, subject=replace(self.subject, lead_id=link("lead-1"))),
            c.Stage.ADMISSION, "admitted", link(), c.OptionalSource(None, c.AbsenceReason.NOT_APPLICABLE),
            c.ReasonCode.ADMISSION_POLICY, c.BasisStatus.EXISTING_POLICY, None, c.AbsenceReason.NOT_APPLICABLE,
            (), (Predicate.AFFECTED_CONSTRUCT,), ())
        self.verification = c.VerificationRecord(
            replace(self.context, relations=(self.relations[0],)), CellStatus.SUCCEEDED,
            c.OptionalSource(self.source(self.receipt_ref, "cell-1"), None),
            c.Blindness(check(None), check(None), check(None), check(None),
                        c.OptionalSource(None, c.AbsenceReason.LEGACY_UNRECORDED), check(None)),
            c.Diversity(check(False), check(False), c.Link(None, c.AbsenceReason.UNKNOWN_MODEL_REVISION)),
            (c.PredicateCoverage(Predicate.AFFECTED_CONSTRUCT, True, (self.source(self.receipt_ref, "cell-1"),),
                                 ("support",), (), (), c.SupportCoverage.SUPPORTED, None),),
            c.EvidenceOverlap((), (), check(None)), check(False), check(False))
        self.basis = c.DecisionBasisRecord(
            replace(self.context, subject=replace(self.subject, package_id=link("package-1")),
                    relations=self.relations), self.source(self.projection_ref, "claim-1"),
            self.source(self.finding_ref, "finding-1"), self.source(self.adjudication_ref, "adjudication-1"),
            (c.RecordRef.of(self.decision),), c.OptionalRecord(c.RecordRef.of(self.verification), None),
            (Predicate.AFFECTED_CONSTRUCT,), (), (self.source(self.projection_ref, "judge-verdict-1"),),
            (self.source(self.scoring_ref, "score-1"),) if scores else ())
        self.products = (self.decision, self.verification, self.basis)
        self.publish()

    def source(self, ref, identity):
        return c.SourceRef(self.root.name, ref["path"], ref["sha256"], link(identity), (c.EvidenceUse.READ,))

    def write(self, name, value, *, pin=True):
        mapped = _remap_attempt_step_path(self.attempt, name)
        path = self.root / mapped
        if isinstance(value, bytes):
            atomic_bytes(path, value)
        else:
            atomic_json(path, value)
        ref = artifact_ref(self.root, path)
        if pin:
            self.artifacts[mapped] = ref
        return ref

    def publish(self, products=None, *, continuations=None, reason=None, legacy=False, mutate_manifest=None,
                mutate_metadata=None):
        products = self.products if products is None else products
        groups = {}
        for row in products:
            groups.setdefault(c.RecordRef.of(row).kind, []).append(row)
        shards = []
        for kind, rows in groups.items():
            path = self.audit_root + "/" + kind.value + "/0001.jsonl"
            self.write(path, b"".join(c.canonical_bytes(row) for row in rows))
            shards.append(c.make_shard(path, rows))
        for path, data in (continuations or {}).items():
            self.write(path, data)
        coverage = tuple(c.CoverageCount(pop, count, count, 0, 0, None) for pop in c.Population
                         for count in (sum(row.record_count for row in shards if row.kind == pop),))
        manifest = c.AuditManifest(self.origin, tuple(shards), coverage)
        path = self.audit_root + "/manifest.json"
        document = manifest.to_dict()
        if mutate_manifest:
            mutate_manifest(document)
        self.write(path, document)
        self.reference = c.ManifestRef.of(path, manifest)
        metadata = {"schema": "appsec-review/review-audit-publication/1", "origin": self.origin.to_dict(),
                    "status": "available" if reason is None else "unavailable",
                    "manifest": self.reference.to_dict() if reason is None else None,
                    "unavailable_reason": reason, "policy": self.policy}
        if mutate_metadata:
            mutate_metadata(metadata)
        metadata_ref = self.write(self.audit_root + "/publication.json", metadata)
        self.published.pop("metadata_path", None)
        self.declare_audit = not legacy
        if not legacy:
            self.published["metadata_path"] = metadata_ref["path"]
        self.accept()
        return manifest

    def accept(self):
        attempt_dir = self.root / self.attempt
        instance_dir = attempt_dir.parent
        declarations = [
            *source_declarations(self.attempt),
            *(audit_declarations(self.attempt) if self.declare_audit else ()),
        ]
        config_sha = file_sha256(self.root / "data/configuration/resolved.json")
        claim_doc = {
            "schema": "appsec-review/attempt-claim/2",
            "run_id": self.root.name,
            "job_id": REVIEW_JOB,
            "instance": "default",
            "attempt_id": "attempt_0001",
            "attempt_path": self.attempt,
            "source_fingerprint": "target-1",
            "evidence_target_snapshot": "target-1",
            "resolved_config_sha256": config_sha,
            "job_config_sha256": "0" * 64,
            "upstream_attempts": {},
            "dataset_contract": declarations,
        }
        atomic_json(attempt_dir / "claim.json", claim_doc)
        atomic_json(self.root / f"data/jobs/{REVIEW_JOB}/attempts/attempt_0001/claim.json", claim_doc)
        GapStreamWriter(attempt_dir / "gaps.jsonl", job_id=REVIEW_JOB).close()
        atomic_json(attempt_dir / "result.json", {"status": "SUCCEEDED", "outputs": self.outputs})
        write_instance_status(
            attempt_dir,
            run_id=self.root.name,
            job_id=REVIEW_JOB,
            instance="default",
            attempt_id="attempt_0001",
            terminal_status="SUCCEEDED",
            source_fingerprint="target-1",
            job_config_sha256="0" * 64,
            resolved_config_sha256=config_sha,
            started_at="2026-01-01T00:00:00Z",
            completed_at="2026-01-01T00:00:01Z",
            duration_ms=1000,
        )
        (self.root / "run.json").unlink(missing_ok=True)
        write_run_metadata(
            self.root,
            run_id=self.root.name,
            target_sha="target-1",
            resolved_config_sha256=config_sha,
            profile="fixture",
            target_root=str(self.root / "target"),
        )
        flip_current_symlink(instance_dir, "attempt_0001")

    def load(self, *, hunter_cell=None):
        accepted = accepted_handoff(self.root, REVIEW_JOB)
        assert accepted is not None
        published = accepted.handoff["outputs"]["publication.publish_handoff"]
        return verify_decision_audit(
            self.root, accepted=accepted, published=published,
            review=read_bound_json(self.root, published["artifact"]),
            scope=read_bound_json(self.root, accepted.handoff["outputs"]["scope.accept_manifest"]["artifact"]),
            projection=read_bound_json(self.root, self.projection_ref), projection_ref=self.projection_ref,
            findings=((self.finding_ref, read_bound_json(self.root, self.finding_ref)),), hunter_cell=hunter_cell)

    def dossier(self):
        return {"run_id": self.root.name, "kind": "confirmed_finding",
                "finding": {**self.finding, **self.finding_ref}, "claim": self.claim,
                "relations": self.projection["relations"]["claim-1"],
                "provenance": {"review_handoff": self.review_ref, "projection": self.projection_ref,
                               "ledger_head_sha256": self.origin.ledger_head_sha256}}


def audit_declarations(attempt: str) -> tuple[dict[str, Any], ...]:
    base = f"{attempt}/out/review_decision_audit/"
    return tuple(
        {
            "output_kind": kind,
            "step": "publication",
            "family": "inference_review",
            "schema": schema,
            "disposition": "protected",
            "authority": "operational",
            "artifacts": [base + pattern],
            "reason": "operator only",
        }
        for kind, schema, pattern in (
            ("review_audit_metadata", "appsec-review/review-audit-publication/1", "publication.json"),
            ("review_decision_audit", c.MANIFEST_SCHEMA, "manifest.json"),
            ("review_decisions", c.DECISION_SCHEMA, "decision/*.jsonl"),
            ("review_verification_coverage", c.VERIFICATION_SCHEMA, "verification_coverage/*.jsonl"),
            ("review_decision_bases", c.BASIS_SCHEMA, "decision_basis/*.jsonl"),
            ("review_audit_continuations", "application/x-ndjson", "continuations/**/*.jsonl"),
        )
    )


def source_declarations(attempt: str) -> tuple[dict[str, Any], ...]:
    return (
        {
            "output_kind": "accepted_scope",
            "step": "scope",
            "family": "inference_review",
            "schema": "appsec-review/inference-review-accepted-scope/1",
            "disposition": "artifact_only",
            "authority": "routing_context",
            "artifacts": [f"{attempt}/out/accepted_scope/**"],
            "reason": "fixture",
        },
        {
            "output_kind": "review_packages",
            "step": "packages",
            "family": "inference_review",
            "schema": "appsec-review/review-package/7",
            "disposition": "artifact_only",
            "authority": "routing_context",
            "artifacts": [f"{attempt}/out/review_packages/**"],
            "reason": "fixture",
        },
        {
            "output_kind": "claim_ledger",
            "step": "publication",
            "family": "inference_review",
            "schema": "appsec-review/ledger-event/1",
            "disposition": "artifact_only",
            "authority": "producer_evidence",
            "artifacts": [f"{attempt}/out/claim_ledger/**"],
            "reason": "fixture",
        },
        {
            "output_kind": "scores_and_findings",
            "step": "publication",
            "family": "inference_review",
            "schema": "appsec-review/finding-package/2",
            "disposition": "artifact_only",
            "authority": "producer_evidence",
            "artifacts": [f"{attempt}/out/scores_and_findings/**"],
            "reason": "fixture",
        },
        {
            "output_kind": "review_cells",
            "step": "lead_review",
            "family": "inference_review",
            "schema": "appsec-review/cell-attempt-receipt/1",
            "disposition": "protected",
            "authority": "provisional",
            "artifacts": [
                f"data/jobs/{REVIEW_JOB}/cells/**",
                f"{attempt}/cells/**",
                f"{attempt}/out/review_cells/**",
            ],
            "reason": "fixture",
        },
    )


def continued_verifier(fixture, relation=None):
    rows = (relation or fixture.relations[0],)
    path = fixture.audit_root + "/continuations/relations/0001.jsonl"
    ref = c.make_continuation(c.ReferenceField.RELATIONS, path, rows, origin=fixture.origin,
                              claim_id=link("claim-1"))
    verifier = replace(fixture.verification, context=replace(fixture.verification.context,
                       relations=(), continuations=(ref,)))
    basis = replace(fixture.basis, verification=c.OptionalRecord(c.RecordRef.of(verifier), None))
    data = c.reference_bytes(ref.field, rows, origin=fixture.origin, claim_id=link("claim-1"))
    return (fixture.decision, verifier, basis), {path: data}


def rebind_manifest(fixture, manifest):
    path = fixture.audit_root + "/manifest.json"
    fixture.write(path, c.canonical_bytes(manifest))
    fixture.reference = c.ManifestRef.of(path, manifest)
    fixture.write(fixture.audit_root + "/publication.json",
                  build_publication(fixture.origin, settings=fixture.settings, manifest=fixture.reference))
    fixture.accept()
