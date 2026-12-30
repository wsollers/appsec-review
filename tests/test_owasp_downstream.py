"""Accepted OWASP authority -> indirect control product -> provisional lead and model context."""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from functools import lru_cache
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from appsec_review.config import load_config

from appsec_review.indexing import products
from appsec_review.indexing.derive import publish_derived
from appsec_review.indexing.store import ShardSet
from appsec_review.jobs.job_review_data_indexing.job import owasp_status
from appsec_review.owasp_workbench import indexes
from appsec_review.owasp_workbench.evidence import EvidenceResolver
from appsec_review.owasp_workbench.engine import agreed_failures, extract_verified_control_gaps, verified_control_gap_candidate
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexIdentity, LogicalIdentity, RetrievalCore, SourceLocation, write_manifest,
)
from appsec_review.review.evidence import classify
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.models import Admissibility, Predicate
from appsec_review.review.package_view import ViewLimits, build_view
from appsec_review.review.packages import assemble_packages
from appsec_review.review.ranking import DEFAULT_RANK_WEIGHTS
from appsec_review.review.scope import accept_manifest
from appsec_review.review.units import build_units
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.validation import validation_scope
from tests.fixtures.inference_review.builder import FEEDS, build_accepted_index_set
from tests.handoff_fixture import write_fixture_handoff


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "docs" / "schemas" / "review-packages.schema.json").read_text(encoding="utf-8"))
CONTROL = "asvs:5.0.0:V1.2.4"
COMPONENT = "component:0001"


@lru_cache(maxsize=1)
def _base_app_config():
    return load_config(ROOT / "appsec-review.toml")


def _fixture(base: Path):
    return build_accepted_index_set(base, omit_feeds=FEEDS, stale_feeds=(), publish_v1_packages=False,
        omit=("codeql", "osv", "ci", "priority", "history", "dependency_advisories", "reference_intelligence"))


class _LazyViews(Mapping[str, Any]):
    def __init__(self, packages: tuple[Any, ...], core: RetrievalCore) -> None:
        self._by_id = {package.package_id: package for package in packages}
        self._core = core
        self._cache: dict[str, Any] = {}

    def __getitem__(self, package_id: str) -> Any:
        if package_id not in self._cache:
            package = self._by_id[package_id]
            self._cache[package_id] = build_view(package.document(), self._core, ViewLimits())
        return self._cache[package_id]

    def __iter__(self) -> Iterator[str]:
        return iter(self._by_id)

    def __len__(self) -> int:
        return len(self._by_id)

    def values(self):  # type: ignore[override]
        return (self[package_id] for package_id in self._by_id)


@dataclass(frozen=True)
class DownstreamArtifacts:
    derived: Any
    projection: dict[str, Any]
    product_rows: tuple[dict[str, Any], ...]
    scope: Any
    collection: Any
    assembly: Any
    core: RetrievalCore
    views: Mapping[str, Any]


def project_and_assemble(fixture) -> DownstreamArtifacts:
    """Project an already accepted real OWASP job publication, without mocking any downstream step.

    The fixture needs only run_root. Its original upstream manifest is left immutable; a new accepted
    retrieval manifest names the control product and the original manifest as an explicit ancestor.
    """
    root = fixture.run_root
    with validation_scope(root):
        scope = accept_manifest(root)
        publication = owasp_status(root)
        store = ShardSet(root, scope.shards)
        rule = products.product_rule("control_evidence")
        context = products.ProductContext(root, scope.target_snapshot, store, {}, {}, publication, 1000, rule.version)
        derived = rule.build(context, rule.select(store))
        projection = publish_derived(
            root, index="precomputed", shard_id="owasp-control-evidence", job_id="job_review_data_indexing",
            unit_id="owasp-downstream", rule="control_evidence", rule_version=rule.version,
            snapshot=scope.target_snapshot, inputs={"owasp": publication["manifest_sha256"],
                                                   "manifest": scope.manifest_sha256},
            build=lambda: derived, producer={"query_set": "control_evidence"})
        identities = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in scope.shards]
        raw = projection["index_identity"]
        identities.append(IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}))
        upstream = {"path": scope.manifest_path.relative_to(root).as_posix(), "sha256": scope.manifest_sha256}
        idx_inst = root / "jobs" / "job_review_data_indexing" / "default"
        existing = sorted(p.name for p in idx_inst.glob("attempt_*") if p.is_dir())
        attempt_id = f"attempt_{len(existing) + 1:04d}"
        attempt_dir = idx_inst / attempt_id
        path = attempt_dir / "out" / "index_manifest" / "index-manifest.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        original_manifest = json.loads(scope.manifest_path.read_text(encoding="utf-8"))
        write_manifest(path, run_id=scope.run_id, target_snapshot=scope.target_snapshot,
                       target_root=Path(original_manifest["target_root"]), indexes=identities,
                       upstream_manifests=[upstream])
        handoff_path = attempt_dir / "result.json"
        write_fixture_handoff(
            root,
            handoff_path,
            {
                "job_id": "job_review_data_indexing",
                "attempt_id": attempt_id,
                "source_fingerprint": scope.target_snapshot,
                "outputs": {"publish.inventory_index": {
                    "index_manifest": {"path": path.relative_to(root).as_posix(), "sha256": file_sha256(path)},
                    "terminal_status": "SUCCEEDED",
                }},
            },
            target_snapshot=scope.target_snapshot,
        )
        pointer_path = root / "data" / "indices" / "accepted.json"
        if pointer_path.is_file():
            pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
            atomic_json(pointer_path, {**pointer, "manifest_path": path.relative_to(root).as_posix(),
                                      "manifest_sha256": file_sha256(path), "handoff_path": handoff_path.relative_to(root).as_posix(),
                                      "handoff_sha256": file_sha256(handoff_path)})
        projected_scope = accept_manifest(root)
        collection = collect_leads(projected_scope)
        assembly = assemble_packages(projected_scope, collection=collection)
        core = RetrievalCore(root.parent, root.name)
        views = _LazyViews(tuple(assembly.packages), core)
        rows = tuple(projected_scope.store.entities(projected_scope.producer("control_evidence").shards,
                                                     kinds=("precomputed_fact",)))
        return DownstreamArtifacts(derived, projection, rows, projected_scope, collection, assembly, core, views)


@dataclass(frozen=True)
class ReviewRoleArtifacts:
    result: Any
    requests: tuple[Any, ...]
    context: Any
    work: Any
    source_identity: str
    cwe_reference: dict[str, Any]


def run_review_roles(fixture, downstream: DownstreamArtifacts, *, package_id: str) -> ReviewRoleArtifacts:
    """Run one actual lead team with the scripted SQL hypothesis; never replace the real role inputs.

    Call once per selected package, after project_and_assemble and outside the OWASP publication scope.
    The chosen package must contain one lead and original resolving source evidence. The script's lead
    alias is nomination only: every predicate citation, including verifier retrieval, uses original source.
    """
    from types import MappingProxyType

    from appsec_review.config import load_config
    from appsec_review.guidance.coverage import crosswalk_tags
    from appsec_review.jobs.job_inference_security_review.job import (
        EVIDENCE_RULES, _taxonomy, package_works, review_context,
    )
    from appsec_review.jobs.job_inference_security_review.teams import run_team
    from appsec_review.review import tool_rules
    from appsec_review.review.claims import normalize_cwe
    from appsec_review.review.identity import sha256_hex
    from appsec_review.review.packages import publish_packages
    from appsec_review.review.references import load_cwe_reference
    from tests.fixtures.inference_review.fake_infer import ScriptedInfer
    from tests.review.test_team_handler import Recording

    root = fixture.run_root
    if root.resolve() != downstream.scope.run_root.resolve():
        raise ValueError("review roles require the same accepted run as the downstream projection")
    package = next(item for item in downstream.assembly.packages if item.package_id == package_id)
    document = package.document()
    if package.kind != "finding_lead" or len(document["lead_menu"]) != 1:
        raise ValueError("the bounded role-delivery helper requires one finding-lead package")
    lead = document["lead_menu"][0]
    assessments = ([lead["control_assessment"]] if lead.get("control_assessment") else [
        entry["control_assessment"] for entry in document["context"] if entry.get("control_assessment")])
    source_kinds = {"source_file", "source_span", "symbol", "ast_node", "ir_entity"}
    references = [ref for assessment in assessments for ref in assessment["evidence"]
                  if ref.get("resolved") is True and ref.get("entity_kind") in source_kinds
                  and ref.get("locator", {}).get("kind") == "source"]
    if not references:
        raise ValueError("role-delivery coverage requires an original resolving OWASP source reference")
    source = references[0]["source_identity"]
    if source not in document["retrieval"]["entity_ids"]:
        raise ValueError("the original OWASP source is outside the package retrieval grant")

    attempt = root / "data" / "jobs" / "job_inference_security_review" / "attempts" / (
        "owasp-role-delivery-" + package.sha256[:16])
    attempt.mkdir(parents=True, exist_ok=True)
    scope_path = attempt / "evidence-map.json"
    atomic_json(scope_path, downstream.scope.evidence_map())
    manifest_path = publish_packages(downstream.assembly, attempt / "assembly")
    _, crosswalk = _taxonomy(ROOT)
    menus = [entry for item in downstream.assembly.packages for entry in item.document()["lead_menu"]]
    fallback = {normalize_cwe(cwe) for entry in menus for cwe in entry.get("rule_cwe", ())}
    fallback.update(normalize_cwe(tag.split(":", 1)[1]) for tag in crosswalk_tags(crosswalk)
                    if tag.startswith("cwe:"))
    reference = load_cwe_reference(root).with_fallback(frozenset(item for item in fallback if item))
    packages_doc = {
        "accepted_cwe_ids": sorted(reference.accepted_ids), "cwe_reference": reference.record(),
        "rule_predicates": {entry["observation_id"]: [item.value for item in tool_rules.lead_predicates(entry)]
                            for entry in menus},
        "packages": [{
            "package_id": package_id, "lane": package.lane, "sha256": package.sha256,
            "rank": [0, package_id], "unit_key": package.unit_key,
            "basis": sha256_hex({"package": package.sha256, "evidence_rules": EVIDENCE_RULES}),
            "entities": document["retrieval"]["entity_ids"],
            "path": (manifest_path.parent / "packages" / f"{package_id}.json").relative_to(root).as_posix(),
        }],
    }
    settings = _base_app_config().job("job_inference_security_review").typed_settings
    settings = replace(settings,
        rounds=replace(settings.rounds, max_rounds=1, stable_rounds_required=1, max_active_claims=1),
        teams=replace(settings.teams, review_teams=1, red_per_team=1, blue_per_team=1, verifier_per_team=1),
        lanes=replace(settings.lanes, lead_max_claims_per_package=1),
        result_cache=replace(settings.result_cache, enabled=False),
        budgets=replace(settings.budgets, budget_team_packages=1, max_model_turns=16,
                        max_input_tokens=1_000_000, max_output_tokens=65_536,
                        max_retrieval_queries=16, timeout_seconds=120),
        retry=replace(settings.retry, max_attempts=1, backoff_seconds=()),
        models=MappingProxyType({name: replace(profile, max_turns=2, max_queries=2, timeout_seconds=30,
                                               max_input_tokens=65_536, max_output_tokens=4096, retries=0)
                                 for name, profile in settings.models.items()}))
    ids = {**fixture.ids, "sast_high": lead["observation_id"],
           "svc/api/handler.py": source, "unit:py-svc": source}
    scripted = ScriptedInfer({"ids": ids})

    def source_only_script(request, *, timeout_seconds):
        response = scripted(request, timeout_seconds=timeout_seconds)
        proposal = deepcopy(response.proposal)
        if request.role == "red_team_analyst":
            for claim in proposal.get("result", {}).get("claims", ()):
                claim["affected"] = [source]
                claim["support"] = {"affected_construct": [source]}
                if claim.get("cwe") not in reference.accepted_ids:
                    claim.pop("cwe", None)
        elif request.role == "independent_verifier":
            if proposal.get("action") == "retrieve":
                for query in proposal["requests"]:
                    query["parameters"]["identity"] = source
            else:
                proposal["result"]["disposition"] = "insufficient_evidence"
                proposal["result"]["why"] = (
                    "Scripted verifier re-retrieved original source; remaining SQL obligations are unresolved.")
                for value in proposal["result"].get("per_predicate", {}).values():
                    value["cites"] = [source]
        return replace(response, proposal=proposal)

    recording = Recording(source_only_script)
    with validation_scope(root):
        context = review_context(run_root=root, run_id=downstream.scope.run_id, attempt_root=attempt,
            repository_root=ROOT, settings=settings, infer=recording,
            manifest_path=downstream.scope.manifest_path, manifest_sha256=downstream.scope.manifest_sha256,
            packages_doc=packages_doc,
            scope_out={"artifact": {"path": scope_path.relative_to(root).as_posix(),
                                   "sha256": file_sha256(scope_path)},
                       "source_languages": {item.identity: item.language for item in downstream.scope.source_files
                                            if item.language},
                       "build_unit_languages": {item.build_unit_id: list(item.languages)
                                                for item in downstream.scope.build_units}})
        import time as _time
        _last_wall = [context.budget.clock()]
        def _nondecreasing_wall():
            now = _time.time()
            if now < _last_wall[0]:
                return _last_wall[0]
            _last_wall[0] = now
            return now
        context.budget.clock = _nondecreasing_wall
        context.receipts_root = attempt / "cells"
        [work] = package_works(root, packages_doc)
        result = run_team(context, work, launch=True)
    return ReviewRoleArtifacts(result, tuple(recording.requests), context, work, source, reference.record())


def _references(fixture, component: str = COMPONENT, path: str = "svc/api/handler.py") -> tuple[dict, dict]:
    scope = accept_manifest(fixture.run_root)
    resolver = EvidenceResolver(RetrievalCore(fixture.runs_dir, fixture.run_id), scope)
    first = resolver.materialize(fixture.ids[path], component_id=component)["reference"]
    if path == "svc/api/handler.py":
        first = resolver.materialize(first["source_identity"], component_id=component,
                                    locator={**first["locator"], "lines": [3, 3]})["reference"]
    counter_path = "svc/api/util.py" if component == COMPONENT else "native/src/io.c"
    second = resolver.materialize(fixture.ids[counter_path], component_id=component)["reference"]
    return first, second


def _record(first: dict, second: dict, *, row_id: str = "owasp:sql", component: str = COMPONENT) -> dict:
    obligation = {"obligation_id": row_id + ":binding", "rule_version": "owasp-proof/1",
                  "subject_id": "db.raw:handler", "scope": {"component_id": component,
                    "build_unit_id": first["build_unit_id"]}, "invariant": "Values are bound separately from SQL",
                  "supported": True, "evidence_mode": "static_source"}
    independent = {"obligation": obligation, "outcome": "satisfied", "supporting": [second],
                   "contradictory": [], "rationale": "A guard is visible only on the inspected alternate path",
                   "assumptions": ["Deployment configuration is unestablished"], "evidence_requests": [],
                   "limitations": ["Static evidence only"], "gaps": [], "hypotheses": [], "citation_checks": []}
    assessed = {"obligation": obligation, "outcome": "not_satisfied", "final_outcome": "not_satisfied",
                "supporting": [], "contradictory": [first], "rationale": "This query call does not bind input",
                "assumptions": ["The caller can supply request input"], "evidence_requests": ["Trace other callers"],
                "limitations": ["No runtime execution"], "gaps": [], "hypotheses": [],
                "citation_checks": [{"reference": first, "resolution": "resolved", "subject_binding": True}],
                "disposition": "dissent", "independent_assessment": independent}
    observation = {"observation_id": row_id + ":hypothesis", "obligation_id": obligation["obligation_id"],
                   "mechanism": "Request input reaches db.raw without parameter binding at this call",
                   "severity": "high", "ship_blocking": False, "state": "awaiting_independent_verification",
                   "evidence": [first], "verification_outcome": "dissent"}
    return {"row_id": row_id, "control_identity": CONTROL, "component_id": component,
            "applicability": "applicable", "assessment_mode": "assessment",
            "control_status": "not_satisfied", "verification_status": "dissent", "lead_eligible": True,
            "execution_completion": "succeeded", "coverage_completeness": "scoped",
            "worker_attempt_count": 1, "reviewer_attempt_count": 2,
            "obligations": [assessed], "observations": [observation],
            "disagreements": [{"obligation_id": obligation["obligation_id"], "worker": "not_satisfied",
                               "reviewer": "satisfied", "reviewer_rationale": independent["rationale"]}],
            # The independent citation intentionally appears only inside the independent assessment.
            "evidence_used": [first], "gaps": ["Alternate paths remain unverified"],
            "limitations": ["This assessment concerns only the named query call"]}


def _publish(fixture, records: list[dict], *, mode: str = "assessment") -> dict:
    scope = accept_manifest(fixture.run_root)
    shard = indexes.publish_shard(fixture.run_root, family="control-result", shard_id="downstream-test",
                                  records=records, fingerprint_inputs={"test": "owasp-downstream"})
    manifest = indexes.publish_manifest(fixture.run_root, run_id=fixture.run_id, shards=[shard],
        accepted_upstream_manifest={"path": scope.manifest_path.relative_to(fixture.run_root).as_posix(),
                                    "sha256": scope.manifest_sha256},
        configuration_sha256="b" * 64, assessment_mode=mode)
    attempts = fixture.run_root / "data" / "jobs" / "job_owasp_control_assessment" / "attempts"
    existing = sorted(path.name for path in attempts.iterdir()) if attempts.is_dir() else []
    attempt_id = f"attempt_{len(existing) + 1:04d}"
    handoff_path = attempts / attempt_id / "handoff.json"
    outputs = {"publication.publish_handoff": {
        "index_manifest": {"path": manifest["path"], "sha256": manifest["sha256"]},
        "terminal_status": "SUCCEEDED",
    }}
    with validation_scope(fixture.run_root):
        write_fixture_handoff(
            fixture.run_root, handoff_path,
            {
                "job_id": "job_owasp_control_assessment", "attempt_id": attempt_id,
                "source_fingerprint": fixture.snapshot, "outputs": outputs,
                "artifacts": [
                    {"path": manifest["path"], "sha256": manifest["sha256"]},
                    {"path": shard["path"], "sha256": shard["sha256"]},
                ],
            },
            target_snapshot=fixture.snapshot,
        )
    atomic_json(attempts.parent / "latest.json", {
        "schema": "appsec-review/latest-handoff/1", "attempt_id": attempt_id,
        "handoff_path": handoff_path.relative_to(fixture.run_root).as_posix(),
        "handoff_sha256": file_sha256(handoff_path),
    })
    return manifest


@pytest.mark.parametrize("verification", [
    "", "dissent", "independently_assessed", "not_required", "pending", "qualification_only",
    "rejected", "uncertain", "unresolved",
])
def test_verified_gaps_share_strict_verification_and_preserve_real_source_pins(tmp_path, verification):
    fixture = _fixture(tmp_path)
    record = _record(*_references(fixture))
    record["verification_status"] = record["obligations"][0]["disposition"] = verification
    record["observations"][0]["summary"] = "A weak, partial, incomplete bypass in prose"
    record["obligations"][0]["status"] = "satisfied"
    resolver = EvidenceResolver(RetrievalCore(fixture.runs_dir, fixture.run_id), accept_manifest(fixture.run_root))
    summary = extract_verified_control_gaps(fixture.run_id, "assessment", [record], resolver=resolver)
    assessment = products._control_assessment(record, {"assessment_mode": "assessment"}, {}, resolver)
    expected = verification == "independently_assessed"
    assert verified_control_gap_candidate(record) is expected
    assert bool(summary["control_gaps"]) is expected
    assert assessment.get("verified_gap", False) is expected
    schema = json.loads((ROOT / "docs/schemas/owasp-workbench/owasp-control-gap.schema.json").read_text())
    jsonschema.validate(summary, schema)
    if expected:
        [gap] = summary["control_gaps"]
        assert gap["verdict"] == "not_satisfied"
        assert summary["gaps_by_verdict"] == {"not_satisfied": 1}
        first = record["evidence_used"][0]
        [span] = [span for span in gap["subject_spans"] if span["ref"] == first["source_identity"]]
        assert span["evidence_reference"] == first
        assert (span["path"], span["start_line"], span["end_line"]) == ("svc/api/handler.py", 3, 3)
        assert len(gap["subject_spans"]) == 2  # Independent counterevidence is retained too.
        gap["subject_spans"] = []
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(summary, schema)


@pytest.mark.parametrize("mutation", ["empty", "source_identity", "publication", "content", "lines"])
def test_verified_gap_summary_rejects_missing_or_changed_evidence(tmp_path, mutation):
    fixture = _fixture(tmp_path)
    record = _record(*_references(fixture))
    record["verification_status"] = record["obligations"][0]["disposition"] = "independently_assessed"
    reference = record["evidence_used"][0]
    if mutation == "empty":
        record.update(evidence_used=[], obligations=[], observations=[])
    elif mutation == "source_identity":
        reference["source_identity"] = "asr:source_file:" + "0" * 64
    elif mutation == "publication":
        reference["publication"]["sha256"] = "0" * 64
    elif mutation == "content":
        reference["content_sha256"] = "0" * 64
    else:
        reference["locator"]["lines"] = [999, 999]
    resolver = EvidenceResolver(RetrievalCore(fixture.runs_dir, fixture.run_id), accept_manifest(fixture.run_root))
    summary = extract_verified_control_gaps(fixture.run_id, "assessment", [record], resolver=resolver)
    assert summary["control_gaps"] == []
    assert summary["verified_gaps_indexed"] == 0
    assert summary["coverage_gaps"][0]["code"] == "unresolved_control_evidence"
    assessment = products._control_assessment(record, {"assessment_mode": "assessment"}, {}, resolver)
    assert not assessment.get("verified_gap")


@pytest.fixture
def downstream(tmp_path):
    fixture = _fixture(tmp_path)
    first, second = _references(fixture)
    record = _record(first, second)
    _publish(fixture, [record])
    return fixture, record, project_and_assemble(fixture)


def test_original_custody_and_independent_dissent_survive_products_packages_and_views(downstream):
    fixture, record, result = downstream
    [lead] = [lead for lead in result.collection.leads if lead.family == "owasp_control"]
    assert lead.path is None and lead.start_line is None and lead.location_exact is False
    assert lead.component_hint == COMPONENT and lead.build_unit_hint == "py-svc"
    assessment = lead.control_assessment
    assert assessment["provisional"] is True and assessment["verification_status"] == "dissent"
    assert assessment["obligations"] == record["obligations"]
    assert assessment["observations"] == record["observations"]
    assert assessment["disagreements"] == record["disagreements"]
    assert assessment["limitations"] == record["limitations"] and assessment["gaps"] == record["gaps"]
    assert assessment["worker_attempt_count"] == 1 and assessment["reviewer_attempt_count"] == 2
    assert len(assessment["evidence"]) == 2
    for evidence in assessment["evidence"]:
        original = {key: value for key, value in evidence.items() if key not in {"resolved", "resolution_gap"}}
        assert evidence["resolved"] is True
        assert original in [record["evidence_used"][0],
                           record["obligations"][0]["independent_assessment"]["supporting"][0]]
    row = result.product_rows[0]
    compact = row["payload"]["result"]
    assert compact["metadata_storage"] == "authoritative_workbench_reference"
    assert "<truncated>" not in json.dumps(compact)
    assert products.load_control_assessment(fixture.run_root, fixture.snapshot, compact) == assessment
    package = next(package for package in result.assembly.packages
                   if package.kind == "finding_lead" and package.lead_ids == (lead.observation_id,))
    document = package.document()
    jsonschema.Draft202012Validator(SCHEMA).validate(document)
    assert document["lead_menu"][0]["control_assessment"] == assessment
    assert document["scope"]["build_unit_id"] == "py-svc"
    assert document["evidence"][0]["resolution"] == "unresolved"
    assert {item["source_identity"] for item in assessment["evidence"]} <= set(document["retrieval"]["entity_ids"])
    view = result.views[package.package_id]
    assert view.document["leads"][0]["where"] == {"path": None, "line": None, "function": None}
    assert view.document["leads"][0]["control_assessment"] == assessment
    source = next(row for row in view.document["source"] if "db.raw" in "\n".join(row["text"]))
    assert source["ref"] == fixture.ids["svc/api/handler.py"]
    assert source["ref"] != lead.observation_id and source["lines"] == "3-3"
    assert source["role"] == "cited_source"


@pytest.mark.parametrize(("mode", "status", "applicability", "has_hypothesis", "expected"), [
    ("qualification", "not_satisfied", "applicable", True, False),
    ("assessment", "cannot_verify", "applicable", True, False),
    ("assessment", "satisfied", "applicable", True, False),
    ("assessment", "not_applicable", "not_applicable", True, False),
    ("assessment", "not_satisfied", "not_applicable", True, False),
    ("assessment", "not_satisfied", "applicable", False, False),
    ("assessment", "not_satisfied", "applicable", True, True),
])
def test_only_concrete_adverse_assessment_can_nominate_a_provisional_lead(
        tmp_path, mode, status, applicability, has_hypothesis, expected):
    fixture = _fixture(tmp_path)
    record = _record(*_references(fixture))
    record.update(control_status=status, applicability=applicability)
    if not has_hypothesis:
        record["observations"] = []
    _publish(fixture, [record], mode=mode)
    result = project_and_assemble(fixture)
    assert bool([lead for lead in result.collection.leads if lead.family == "owasp_control"]) is expected
    if mode == "qualification":
        assert result.derived.coverage[0][1] == "partial"
        assert any("qualification-only" in gap for gap in result.derived.gaps)
        for package in result.assembly.packages:
            assert "control_assessment" not in json.dumps(package.document())
            assert "control_assessment" not in json.dumps(result.views[package.package_id].document)


@pytest.mark.parametrize("mutation", ["run", "target", "component", "build", "publication", "content", "lines"])
def test_foreign_or_changed_underlying_custody_is_a_gap_not_a_lead(tmp_path, mutation):
    fixture = _fixture(tmp_path)
    record = _record(*_references(fixture))
    # Leave evidence_used intact: references buried in the independent review must also be checked.
    reference = record["obligations"][0]["independent_assessment"]["supporting"][0]
    if mutation == "run":
        reference["run_id"] = "another-run"
    elif mutation == "target":
        reference["target_snapshot"] = "target-sha256:" + "8" * 64
    elif mutation == "component":
        reference["component_id"] = "component:0002"
    elif mutation == "build":
        reference["build_unit_id"] = "native-main"
    elif mutation == "publication":
        reference["publication"]["manifest_sha256"] = "0" * 64
    elif mutation == "content":
        reference["content_sha256"] = "0" * 64
    else:
        reference["locator"]["lines"] = [900, 901]
    _publish(fixture, [record])
    result = project_and_assemble(fixture)
    assert not [lead for lead in result.collection.leads if lead.family == "owasp_control"]
    assert result.product_rows[0]["payload"]["result"]["unresolved_evidence"] == 1
    assert any("citation(s)" in gap.reason for gap in result.collection.gaps if gap.producer == "owasp_control")


def test_precomputed_interpretation_is_indirect_even_with_only_resolving_source(downstream):
    _fixture, _record_value, result = downstream
    [lead] = [lead for lead in result.collection.leads if lead.family == "owasp_control"]
    payload = {"schema": "appsec-review/precomputed-fact/1", "result": lead.control_assessment}
    assert all(item["resolved"] for item in lead.control_assessment["evidence"])
    for predicate in Predicate:
        assert classify(EntityKind.PRECOMPUTED_FACT, predicate, tuple(Predicate),
                        fact_payload=payload) is Admissibility.INDIRECT


def test_an_answer_that_depends_on_a_switch_is_neither_a_pass_nor_a_lead_for_later_steps(tmp_path):
    fixture = _fixture(tmp_path)
    row = _record(*_references(fixture))
    row.update(control_status="cannot_verify", verification_status="unresolved", lead_eligible=False)
    row["observations"] = []
    row["obligations"][0].update(outcome="cannot_verify", final_outcome="depends_on_switch", disposition="depends_on_switch",
                                 depends_on_switch=["CheckEnabled"])
    _publish(fixture, [row])
    controls = [entry for package in project_and_assemble(fixture).assembly.packages
                for entry in package.resolved()["context"] if entry.get("control_assessment")]
    assert controls and {entry["role"] for entry in controls} == {"control_context"}
    assert {entry["control_assessment"]["control_status"] for entry in controls} == {"cannot_verify"}
    assert not agreed_failures(row) and not verified_control_gap_candidate(row)


def test_scoped_effective_controls_reach_blue_context_without_claiming_component_safety(tmp_path):
    fixture = _fixture(tmp_path)
    row = _record(*_references(fixture))
    row.update(control_status="satisfied", verification_status="independently_assessed", lead_eligible=False)
    row["observations"] = []
    row["obligations"][0].update(outcome="satisfied", final_outcome="satisfied",
                                  disposition="independently_assessed")
    native = _record(*_references(fixture, "component:0002", "native/src/parse.c"),
                     row_id="native-only", component="component:0002")
    native.update(control_status="satisfied", lead_eligible=False)
    _publish(fixture, [row, native])
    result = project_and_assemble(fixture)
    packages = [item for item in result.assembly.packages if item.document()["scope"]["component_id"] == COMPONENT]
    assert packages
    for package in packages:
        raw = package.document()
        jsonschema.Draft202012Validator(SCHEMA).validate(raw)
        document = package.resolved()
        controls = [entry["control_assessment"] for entry in document["context"] if entry["role"] == "control_context"]
        if fixture.ids["svc/api/handler.py"] not in document["scope"]["source_ids"]:
            assert not controls
            continue
        assert controls and all(item["component_id"] == COMPONENT for item in controls)
        assert controls[0]["control_status"] == "satisfied"
        assert controls[0]["obligations"] == row["obligations"]
        assert "component-safety proof" in controls[0]["interpretation"]
        assert {item["source_identity"] for item in controls[0]["evidence"]} <= set(document["retrieval"]["entity_ids"])
        view_doc = result.views[package.package_id].document
        if raw.get("unit_context") is not None:
            assert view_doc["unit_context"]["sha256"] == raw["unit_context"]["sha256"]
        else:
            view_controls = [entry["control_assessment"] for entry in view_doc["other_context"]
                             if entry["role"] == "control_context"]
            assert view_controls == controls


def test_scanner_and_owasp_same_underlying_source_are_not_independent_or_extra_hints(downstream):
    fixture, _record_value, result = downstream
    [owasp] = [lead for lead in result.collection.leads if lead.family == "owasp_control"]
    assert owasp.duplicate_of == fixture.ids["sast_high"]
    scanner_package = next(item for item in result.assembly.packages
                           if item.kind == "finding_lead" and item.lead_ids == (fixture.ids["sast_high"],))
    assert owasp.observation_id not in {row["ref"] for row in scanner_package.document()["neighborhood"]["corroboration"]}
    scanner = next(lead for lead in result.collection.leads if lead.observation_id == fixture.ids["sast_high"])
    single = replace(result.collection, leads=(replace(scanner, reported_severity="medium"),))
    duplicate = replace(single, leads=(*single.leads, replace(owasp, reported_severity="medium")))
    for collection in (single, duplicate):
        units = build_units(result.scope, collection, unit_max_files=100)
        hints = sum(signal.value or 0 for unit in units for signal in unit.signals if signal.signal == "lead_hints")
        assert hints == DEFAULT_RANK_WEIGHTS.lead_hint_medium


@pytest.mark.parametrize("own_failure", [False, True])
def test_one_answer_recorded_for_two_components_is_one_finding(tmp_path, own_failure):
    fixture = _fixture(tmp_path)
    asked = _record(*_references(fixture, "component:0002", "native/src/parse.c"), row_id="owasp:asked",
                    component="component:0002")
    copy = _record(*_references(fixture, path="svc/api/util.py"), row_id="owasp:copy")
    copy["shared_answer_count"] = 1
    copy["shared_answers"] = [{"obligation_id": "owasp:copy:binding", "asked_row_id": "owasp:asked",
                               "asked_obligation_id": "owasp:asked:binding"}]
    if own_failure:
        other = _record(*_references(fixture, path="svc/api/util.py"), row_id="owasp:own")
        copy["obligations"] += other["obligations"]
        copy["observations"] += other["observations"]
    _publish(fixture, [asked, copy])
    result = project_and_assemble(fixture)
    leads = {lead.control_assessment["workbench_reference"]["row_id"]: lead
             for lead in result.collection.leads if lead.family == "owasp_control"}
    original = leads["owasp:asked"]
    assert leads["owasp:copy"].duplicate_of == (
        None if own_failure else original.duplicate_of or original.observation_id)
    assert {leads["owasp:copy"].observation_id, original.observation_id} <= {
        identity for package in result.assembly.packages for identity in package.lead_ids}


def test_password_reasoning_is_preserved_but_literal_credentials_are_redacted(tmp_path):
    fixture = _fixture(tmp_path)
    row = _record(*_references(fixture))
    rationale = "Password verification is unestablished; check password hashing."
    row["obligations"][0]["rationale"] = rationale
    row["obligations"][0]["limitations"] = ["password = plaintext-fixture-credential"]
    _publish(fixture, [row])
    result = project_and_assemble(fixture)
    [lead] = [lead for lead in result.collection.leads if lead.family == "owasp_control"]
    assert lead.control_assessment["obligations"][0]["rationale"] == rationale
    assert "plaintext-fixture-credential" not in json.dumps(lead.control_assessment)
    assert "<redacted:" in json.dumps(lead.control_assessment)


def test_authoritative_workbench_tampering_is_not_hidden_by_projection(downstream):
    fixture, _record_value, result = downstream
    reference = result.product_rows[0]["payload"]["result"]["workbench_reference"]
    path = fixture.run_root / reference["path"]
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="control-result shard changed"):
        collect_leads(result.scope)


def test_original_upstream_manifest_is_pinned_and_path_confined(tmp_path):
    fixture = _fixture(tmp_path)
    _publish(fixture, [_record(*_references(fixture))])
    status = owasp_status(fixture.run_root)
    status["accepted_upstream_manifest"] = {"path": "../outside.json", "sha256": "0" * 64}
    scope = accept_manifest(fixture.run_root)
    context = products.ProductContext(fixture.run_root, fixture.snapshot, scope.store, {}, {}, status, 100, "test")
    with pytest.raises(ValueError):
        products.product_rule("control_evidence").build(context, ())


def test_missing_workbench_is_unavailable_not_clean(tmp_path):
    status = owasp_status(tmp_path)
    store = ShardSet(tmp_path, ())
    context = products.ProductContext(tmp_path, "target-sha256:" + "7" * 64, store, {}, {}, status, 100, "test")
    derived = products.product_rule("control_evidence").build(context, ())
    assert not derived.entities and derived.coverage[0][1] == "unavailable"
    assert "no completed index" in derived.gaps[0]


def test_declaration_only_hypothesis_cannot_become_a_vulnerability_lead(tmp_path):
    fixture = _fixture(tmp_path)
    scope = accept_manifest(fixture.run_root)
    resolver = EvidenceResolver(RetrievalCore(fixture.runs_dir, fixture.run_id), scope)
    declaration = resolver.materialize(fixture.ids["component:svc"], component_id=COMPONENT)["reference"]
    _, second = _references(fixture)
    row = _record(declaration, second)
    _publish(fixture, [row])
    result = project_and_assemble(fixture)
    assert not [lead for lead in result.collection.leads if lead.family == "owasp_control"]
    assert result.product_rows[0]["payload"]["result"]["lead_eligible"] is False


def test_deep_original_source_custody_is_lossless_without_weakening_index_sanitization(tmp_path):
    from appsec_review.retrieval.source_resolution import generated_path, publish_source
    from tests.review.test_packages_memory_context import _publish as append_shards

    fixture = _fixture(tmp_path)
    data = (fixture.target / "svc/api/handler.py").read_bytes()
    sha = file_sha256(fixture.target / "svc/api/handler.py")
    workspace_path = "out/query.py"
    canonical = LogicalIdentity.derive(EntityKind.SOURCE_FILE, fixture.snapshot, {
        "build_unit_id": "py-svc", "workspace_path": workspace_path, "sha256": sha,
        "format": "generated-source"})
    path = generated_path(canonical.value, workspace_path)
    artifact = {"canonical_identity": canonical.value, "workspace_path": workspace_path, "sha256": sha,
                "kind": "generated-source", "scope_role": "deliverable", "artifact_origin": "build-output"}
    backing = publish_source(fixture.run_root, target_snapshot=fixture.snapshot, logical_path=path,
        artifact=artifact, build_unit_id="py-svc", handoff_sha256="a" * 64, data=data)
    lines = data.splitlines(keepends=True)
    identity = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, fixture.snapshot, {"deep-custody": path})
    custody = {"source_domain": "generated", "source_backing": backing}
    location = SourceLocation(fixture.snapshot, path, sha,
        sum(map(len, lines[:2])), sum(map(len, lines[:3])), 3, 3, 1, 21, custody, "fixture-exact", 1.0)
    entity = EntityRecord(identity, "deep-source", "deep-source", "query source",
                          {"component_id": COMPONENT, "build_unit_id": "py-svc"}, location)
    append_shards(fixture, [("source", "deep-custody", {"job": "job_target_catalog"},
                            [entity], [], ("deep-custody", "complete", None))])
    scope = accept_manifest(fixture.run_root)
    resolver = EvidenceResolver(RetrievalCore(fixture.runs_dir, fixture.run_id), scope)
    reference = resolver.materialize(identity.value, component_id=COMPONENT)["reference"]
    assert reference["locator"]["source_custody"] == custody
    _, second = _references(fixture)
    _publish(fixture, [_record(reference, second)])
    result = project_and_assemble(fixture)
    [lead] = [lead for lead in result.collection.leads if lead.family == "owasp_control"]
    preserved = lead.control_assessment["observations"][0]["evidence"][0]
    assert preserved == reference
    assert preserved["locator"]["source_custody"]["source_backing"]["sha256"] == backing["sha256"]
    assert "<truncated>" not in json.dumps(lead.control_assessment)
    assert "<truncated>" not in json.dumps(result.product_rows)


def test_trusted_service_authorization_control_maps_to_permission_weakness():
    record = {"control_identity": "asvs:5.0.0:V8.3.1", "component_id": COMPONENT}
    result = products._control_assessment(record, {}, {}, None)
    assert result["rule_cwe"] == ["CWE-862"]


@pytest.mark.parametrize("satisfied", [False, True], ids=["adverse", "benign-context"])
def test_synthetic_publication_reaches_actual_red_blue_and_verifier_requests(tmp_path, satisfied):
    """This smoke seeds a synthetic accepted row; the coordinator covers the actual OWASP job."""
    from tests.fixtures.inference_review.fake_infer import NARRATIVES

    fixture = _fixture(tmp_path)
    row = _record(*_references(fixture))
    if satisfied:
        row.update(control_status="satisfied", verification_status="independently_assessed", lead_eligible=False)
        row["observations"] = []
        row["obligations"][0].update(outcome="satisfied", final_outcome="satisfied",
                                     disposition="independently_assessed")
    _publish(fixture, [row])
    downstream = project_and_assemble(fixture)
    if satisfied:
        assert not any(lead.family == "owasp_control" for lead in downstream.collection.leads)
        package = next(item for item in downstream.assembly.packages if item.kind == "finding_lead"
                       and item.lead_ids == (fixture.ids["sast_high"],))
    else:
        package = next(item for item in downstream.assembly.packages if item.kind == "finding_lead"
                       and item.lead_family == "owasp_control")
    original_ids = dict(fixture.ids)
    roles = run_review_roles(fixture, downstream, package_id=package.package_id)
    assert fixture.ids == original_ids
    assert roles.result.launched and roles.result.claims
    assert roles.cwe_reference["source"] == "fallback"
    assert "mitre_feed_unavailable" in roles.cwe_reference["gap"]
    assert {request.role for request in roles.requests} >= {
        "red_team_analyst", "blue_team_refuter", "independent_verifier"}
    assert all(cell.status.value == "succeeded" for cell in roles.result.cells)
    assert roles.result.relations
    assert all(relation.entity_id == roles.source_identity for relation in roles.result.relations)
    assert all(not round_record["variant_seed_ids"] for round_record in roles.result.rounds)
    [verifier] = [cell for cell in roles.result.cells if cell.role.value == "independent_verifier"]
    retrieved = [relation for relation in roles.result.relations if relation.producing_cell_id == verifier.cell_id]
    assert retrieved and all(relation.retrieval_receipt_sha256 == verifier.receipt_sha256 for relation in retrieved)
    assert any(request.transcript for request in roles.requests if request.role == "independent_verifier")
    for request in roles.requests:
        if request.role not in {"red_team_analyst", "blue_team_refuter", "independent_verifier"}:
            continue
        view = request.task_input["input"]["package"]
        assessments = ([item["control_assessment"] for item in view["leads"] if item.get("control_assessment")]
                       + [item["control_assessment"] for item in view["other_context"]
                          if item.get("control_assessment")])
        assessment = next(item for item in assessments if item["control_identity"] == CONTROL)
        assert assessment["control_status"] == ("satisfied" if satisfied else "not_satisfied")
        assert assessment["obligations"] == row["obligations"]
        assert assessment["limitations"] == row["limitations"]
        assert assessment["disagreements"] == row["disagreements"]
        assert all(evidence["resolved"] for evidence in assessment["evidence"])
        if request.role == "independent_verifier":
            assert "statement" not in request.task_input["input"]["claim"]
            text = json.dumps(asdict(request))
            assert NARRATIVES["C2"] not in text and "blue rationale" not in text


def test_full_pinned_catalog_reuses_verified_publication_and_component_work(tmp_path, monkeypatch):
    """All selected real catalog identities survive; synthetic unknown rows share original citations."""
    from collections import Counter
    from time import perf_counter

    from appsec_review.config import load_config
    from appsec_review.owasp_workbench.standards import control_records, load_catalogs
    from appsec_review.storage import shared

    fixture = _fixture(tmp_path)
    scope = accept_manifest(fixture.run_root)
    settings = load_config(ROOT / "appsec-review.toml").job("job_owasp_control_assessment").settings
    controls = control_records(load_catalogs(ROOT, settings["standards"]),
                              asvs_level=settings["asvs_level"], masvs_profile=settings["masvs_profile"])
    resolver = EvidenceResolver(RetrievalCore(fixture.runs_dir, fixture.run_id), scope)
    first, second = _references(fixture)
    rows = []
    for component in scope.components:
        reference = resolver.materialize(component.identity, component_id=component.component_id)["reference"]
        for control in controls:
            row_id = component.component_id + ":" + control["control_identity"]
            if component.component_id == COMPONENT and control["control_identity"].endswith(":V1.2.4"):
                row = _record(first, second, row_id=row_id)
                row["control_identity"] = control["control_identity"]
            else:
                row = {"row_id": row_id, "control_identity": control["control_identity"],
                       "component_id": component.component_id, "assessment_mode": "assessment",
                       "applicability": "conditional", "control_status": "cannot_verify",
                       "verification_status": "unresolved", "lead_eligible": False,
                       "obligations": [], "observations": [], "evidence_used": [reference],
                       "limitations": ["Original component declaration is not implemented-control proof"],
                       "gaps": ["No supported source proof procedure for this selected control"]}
            rows.append(row)
    assert len(rows) >= 500
    publication = _publish(fixture, rows)
    component_ids = {component.identity for component in scope.components}
    lookups, hashes, consumptions = Counter(), Counter(), Counter()
    query = EvidenceResolver.query
    hash_file = products.file_sha256
    consume = shared.consume_named
    manifest_path = fixture.run_root / publication["path"]
    published = json.loads(manifest_path.read_text(encoding="utf-8"))
    shard_path = fixture.run_root / published["shards"][0]["path"]
    authority_paths = {manifest_path, shard_path}

    def bounded_query(self, method, **parameters):
        if method == "find":
            identity = parameters["identity"]
            lookups[identity] += 1
            if identity in component_ids:
                assert lookups[identity] <= 3, "a shared component citation was resolved again for another row"
        return query(self, method, **parameters)

    def counted_hash(path):
        if Path(path) in authority_paths:
            hashes[Path(path)] += 1
        return hash_file(path)

    def counted_consume(root, path, **parameters):
        if Path(path) in authority_paths:
            consumptions[Path(path)] += 1
        return consume(root, path, **parameters)

    monkeypatch.setattr(EvidenceResolver, "query", bounded_query)
    monkeypatch.setattr(products, "file_sha256", counted_hash)
    monkeypatch.setattr(shared, "consume_named", counted_consume)
    started = perf_counter()
    downstream = project_and_assemble(fixture)
    elapsed = perf_counter() - started
    assert len(downstream.product_rows) == 1
    assert {row["payload"]["result"]["workbench_reference"]["row_id"] for row in downstream.product_rows} == {
        row["row_id"] for row in rows if row["control_status"] == "not_satisfied"}
    assert all(row["payload"]["result"]["unresolved_evidence"] == 0 for row in downstream.product_rows)
    assert sum(row["payload"]["result"]["control_status"] == "cannot_verify"
               for row in downstream.product_rows) == 0
    ledger = json.loads(shard_path.read_text())["records"]
    assert {row["row_id"] for row in ledger} == {row["row_id"] for row in rows}
    assert any(f"{len(rows) - 1} coverage-only" in gap for gap in downstream.derived.gaps)
    assert len([lead for lead in downstream.collection.leads if lead.family == "owasp_control"]) == 1
    assert {identity: lookups[identity] for identity in component_ids} == {
        identity: 0 for identity in component_ids}
    assert hashes == Counter({shard_path: 3})
    assert consumptions == Counter({shard_path: 3})
    assert downstream.assembly.packages
    assert all(len(package.body) <= downstream.assembly.manifest["settings"]["max_package_bytes"]
               for package in downstream.assembly.packages)
    assert not any(gap.producer == "owasp_control" and "max_package_bytes" in gap.reason
                   for gap in downstream.assembly.gaps)
    assert len([package for package in downstream.assembly.packages
                if package.lead_family == "owasp_control"]) == 1
    assert any(entry.get("control_assessment", {}).get("control_status") == "not_satisfied"
               for view in downstream.views.values() for entry in view.document["other_context"])
    print(json.dumps({"catalog_control_rows": len(rows), "component_find_queries": sum(
        lookups[identity] for identity in component_ids), "original_find_queries": sum(lookups.values()),
        "authority_hash_checks": sum(hashes.values()), "authority_consumptions": sum(consumptions.values()),
        "downstream_seconds": round(elapsed, 3)}, sort_keys=True))


def test_control_citation_cache_requires_the_full_original_binding(tmp_path):
    fixture = _fixture(tmp_path)
    first, second = _references(fixture)
    _publish(fixture, [_record(first, second)])
    resolver = products._control_resolver(fixture.run_root, fixture.snapshot, owasp_status(fixture.run_root))
    expected = resolver.resolve(first, component_id=COMPONENT)
    for field, value in (
        ("run_id", "foreign-run"), ("target_snapshot", "target-sha256:" + "0" * 64),
        ("component_id", "component:0002"), ("build_unit_id", "unaccepted-unit"),
        ("content_sha256", "0" * 64), ("resolved", True),
        ("publication", {**first["publication"], "sha256": "0" * 64}),
        ("locator", {**first["locator"], "lines": [1, 2]}),
        ("locator", {**first["locator"], "source_custody": {"unaccepted": True}}),
    ):
        changed = deepcopy(first)
        changed[field] = value
        with pytest.raises(ValueError):
            resolver.resolve(changed, component_id=COMPONENT)
    with pytest.raises(ValueError, match="different or unresolved component"):
        resolver.resolve(first, component_id="component:0002")
    assert resolver.resolve(first, component_id=COMPONENT) == expected


def test_control_authority_cache_is_scoped_to_run_snapshot_manifest_shard_and_row(downstream):
    fixture, _row, artifacts = downstream
    compact = artifacts.product_rows[0]["payload"]["result"]
    cache = {}
    expected = products.load_control_assessment(fixture.run_root, fixture.snapshot, compact, cache=cache)
    assert expected["production_eligible"]
    with pytest.raises(ValueError, match="different target snapshot"):
        products.load_control_assessment(fixture.run_root, "target-sha256:" + "0" * 64, compact, cache=cache)
    other_run_root = fixture.run_root.parent / "another-accepted-run"
    with pytest.raises((ValueError, OSError)):
        products.load_control_assessment(other_run_root, fixture.snapshot, compact, cache=cache)
    for field, value in (("row_id", "missing-control"), ("shard_id", "different-shard"),
                         ("path", "../outside.json"), ("sha256", "0" * 64),
                         ("manifest_sha256", "0" * 64)):
        changed = deepcopy(compact)
        changed["workbench_reference"][field] = value
        with pytest.raises(ValueError):
            products.load_control_assessment(fixture.run_root, fixture.snapshot, changed, cache=cache)
    assert products.load_control_assessment(fixture.run_root, fixture.snapshot, compact, cache=cache) == expected


def test_control_authority_row_index_keeps_duplicate_identities_ambiguous(tmp_path):
    fixture = _fixture(tmp_path)
    first, second = _references(fixture)
    valid = _record(first, second, row_id="unique")
    duplicate = _record(first, second, row_id="ambiguous")
    _publish(fixture, [valid, duplicate, duplicate])
    publication = owasp_status(fixture.run_root)
    [shard] = publication["shards"]
    reference = {"manifest_path": publication["manifest_path"],
                 "manifest_sha256": publication["manifest_sha256"],
                 **{key: shard[key] for key in ("shard_id", "path", "sha256")}, "row_id": "unique"}
    cache = {}
    assert products.load_control_assessment(fixture.run_root, fixture.snapshot,
        {"workbench_reference": reference}, cache=cache)["production_eligible"]
    with pytest.raises(ValueError, match="missing or ambiguous"):
        products.load_control_assessment(fixture.run_root, fixture.snapshot,
            {"workbench_reference": {**reference, "row_id": "ambiguous"}}, cache=cache)
