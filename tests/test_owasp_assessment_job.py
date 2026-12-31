from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from functools import lru_cache
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from appsec_review.config import load_config
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.inference.errors import ModelOutputError, ProviderError
from appsec_review.jobs.job_final_publication_gate.classify import unanswered_packages
from appsec_review.jobs.job_owasp_control_assessment import build_job
from appsec_review.observability import EventLog
from appsec_review.owasp_workbench import WorkbenchIndex
from appsec_review.owasp_workbench.assessment import TURN_SCHEMA
from appsec_review.owasp_workbench.obligations import procedure_for, subjects
from appsec_review.runtime import JobContext
from appsec_review.retrieval.model import canonical_json
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import publication_scope
from appsec_review.storage.validation import validation_scope
from tests.fixtures.inference_review import builder


ROOT = Path(__file__).parents[1]


@lru_cache(maxsize=1)
def _base_app_config():
    return load_config(ROOT / "appsec-review.toml")


def accepted_fixture(path, *, source=None, extra_files=None, **kwargs):
    source = source or (
        "def get(q):\n    import db\n"
        "    result = db.raw('SELECT name FROM users WHERE id = ' + q)\n    return result\n"
    )
    # T-5008: the workbench reads the target class from the collation facets; the fixture's svc component
    # is an HTTP login route (target:web-api) unless a test says otherwise.
    kwargs.setdefault("facets", True)
    kwargs.setdefault("stale_feeds", ())
    kwargs.setdefault("publish_v1_packages", False)
    default_omit = ("codeql", "osv", "ci", "history", "dependency_advisories", "reference_intelligence",
                    "opengrep", "cppcheck", *( () if kwargs.get("secrets") else ("gitleaks",) ))
    kwargs.setdefault("omit", default_omit)
    with patch.dict(builder.FILES, {"svc/api/handler.py": ("Python", source), **(extra_files or {})}):
        return builder.build_accepted_index_set(path, omit_feeds=builder.FEEDS, **kwargs)


def context_for(fixture, *, attempt: int = 1, manifest_path=None, retries=0, **overrides) -> JobContext:
    application = _base_app_config()
    config = application.job("job_owasp_control_assessment")
    settings = deepcopy(dict(config.settings))
    overrides.setdefault("asvs_level", 1)
    overrides.setdefault("max_batch_size", 32)
    overrides.setdefault("review_flow", "direct")  # ScriptedAssessment speaks the retrieve/final protocol.
    settings.update({"enabled": True, **overrides})
    settings["model"]["retries"] = retries
    settings["models"][settings["reviewer_profile"]]["retries"] = retries
    settings["models"][settings["reviewer_profile"]]["model"] = "claude-sonnet-5-5"  # not the assessor's model
    if settings["mode"] == "qualification":
        settings["model"]["enabled"] = False
        settings["models"][settings["reviewer_profile"]]["enabled"] = False
    manifest = manifest_path or (fixture.run_root / "jobs" / "job_review_data_indexing" / "default" / "attempt_0001" / "out" / "index_manifest" / "index-manifest.json")
    resolved = fixture.run_root / "data" / "configuration" / "resolved.json"
    if not resolved.is_file():
        document = json.loads(application.resolved_json)
        document["jobs"][config.job_id]["settings"] = settings
        atomic_json(resolved, document)
        atomic_json(resolved.with_name("manifest.json"), {"resolved_sha256": file_sha256(resolved)})
    attempt_id = f"attempt_{attempt:04d}"
    attempt_root = fixture.run_root / "jobs" / config.job_id / "default" / attempt_id
    atomic_json(attempt_root / "claim.json", {
        "schema": "appsec-review/attempt-claim/1", "run_id": fixture.run_id, "job_id": config.job_id,
        "attempt_id": attempt_id, "attempt_path": attempt_root.relative_to(fixture.run_root).as_posix(),
        "source_fingerprint": fixture.snapshot, "orchestration": {},
        "resolved_config_sha256": file_sha256(resolved), "input_identity": None, "upstream_handoffs": {},
    })
    return JobContext(
        fixture.run_id, attempt_id, "test", ROOT, fixture.run_root, attempt_root,
        fixture.runs_dir / "metadata", {}, replace(config, settings=settings),
        EventLog(attempt_root / "events.jsonl"), source_fingerprint=fixture.snapshot,
        input_manifest_path=manifest, input_manifest_sha256=file_sha256(manifest),
        evidence_target_snapshot=fixture.snapshot,
    )


class ScriptedAssessment:
    """A transport double, not a proof oracle: application acceptance is exercised separately."""

    def __init__(self, *, outcome="not_satisfied", reviewer_outcome=None, corrupt=None,
                 usage=True, error=None, retrieve=False, retrieval_identity=None, assumptions=()):
        self.outcome = outcome
        self.reviewer_outcome = reviewer_outcome or outcome
        self.corrupt = corrupt
        self.usage = usage
        self.error = error
        self.retrieve = retrieve
        self.retrieval_identity = retrieval_identity
        self.assumptions = assumptions
        self.calls: list[ReviewModelRequest] = []

    def __call__(self, request, *, timeout_seconds):
        assert isinstance(request, ReviewModelRequest)
        assert timeout_seconds > 0
        self.calls.append(request)
        if self.error is not None:
            raise self.error
        # The assembled request carries each evidence record once (owasp_workbench/batching.py); rows cite
        # it by evidence_ids. The double re-joins them without mutating the request.
        shared = request.task_input["evidence"]
        packages = [{**package, "evidence_references": [shared[identity] for identity in package["evidence_ids"]]}
                    for package in request.task_input["packages"]]
        assert all("evidence_references" not in package for package in request.task_input["packages"])
        if self.retrieve and not request.transcript:
            reference = packages[0]["evidence_references"][0]["reference"]
            return ModelResult({"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{
                "source_identity": self.retrieval_identity or reference["source_identity"],
                "locator": reference["locator"],
            }]})
        outcome = self.reviewer_outcome if request.role == "independent_reviewer" else self.outcome
        rows = []
        for package in packages:
            rule = procedure_for(package["control"], languages=["python"])
            obligations = []
            for obligation in package["proof_obligations"]:
                if not obligation.get("supported"):
                    continue
                evidence = next((item for item in package["evidence_references"]
                                 if "excerpt" in item and obligation["subject_id"] in subjects(rule, item)), None)
                if evidence is None:
                    # The subject's record is outside this request (package evidence bound or budget trim);
                    # an honest bounded worker does not cite unrelated evidence for it.
                    obligations.append({
                        "obligation_id": obligation["obligation_id"], "subject_id": obligation["subject_id"],
                        "outcome": "cannot_verify", "rationale": "The named subject's source is not in the request.",
                        "supporting": [], "contradictory": [], "assumptions": [],
                        "evidence_requests": ["Resolve the named subject's source by identity"],
                        "hypotheses": [], "limitations": ["Static subject only; no exploitation claim."],
                    })
                    continue
                reference = deepcopy(evidence["reference"])
                if self.corrupt:
                    self.corrupt(reference, package, request)
                adverse = outcome == "not_satisfied"
                obligations.append({
                    "obligation_id": obligation["obligation_id"], "subject_id": obligation["subject_id"],
                    "outcome": outcome,
                    "rationale": "WORKER_ONLY_REASON" if request.role == "control_assessor" else "Fresh evidence review",
                    "supporting": [reference] if outcome == "satisfied" else [],
                    "contradictory": [reference] if adverse else [],
                    "assumptions": list(self.assumptions),
                    "evidence_requests": ["Need additional context"] if outcome == "cannot_verify" else [],
                    "hypotheses": [{"mechanism": "Dynamic SQL reaches the named raw query call",
                                    "severity": "high", "ship_blocking": True}] if adverse else [],
                    "limitations": ["Static subject only; no exploitation claim."],
                })
            rows.append({"row_id": package["row_id"], "obligations": obligations})
        return ModelResult({"schema": TURN_SCHEMA, "action": "final", "results": rows},
                           input_tokens=100 if self.usage else None,
                           output_tokens=50 if self.usage else None,
                           served_model=request.model, served_provider="offline-test")


def _publish_accepted_handoff(fixture, context: JobContext, outputs: dict) -> None:
    from appsec_review.storage.shared import reference
    from tests.handoff_fixture import write_fixture_handoff

    run_root = fixture.run_root
    pub_handoff = outputs["publication.publish_handoff"]
    manifest_ref = pub_handoff["index_manifest"]
    manifest_doc = json.loads((run_root / manifest_ref["path"]).read_text(encoding="utf-8"))
    handoff_path = context.attempt_root / "handoff.json"
    with validation_scope(run_root):
        attempt_refs = [
            reference(run_root, f)
            for f in sorted(context.attempt_root.rglob("*"))
            if f.is_file() and not f.is_symlink()
        ]
        by_path = {
            item["path"]: {"path": item["path"], "sha256": item["sha256"]}
            for item in (
                {"path": manifest_ref["path"], "sha256": manifest_ref["sha256"]},
                {"path": pub_handoff["artifact"]["path"], "sha256": pub_handoff["artifact"]["sha256"]},
                *manifest_doc.get("shards", ()),
                *attempt_refs,
            )
        }
        write_fixture_handoff(
            run_root,
            handoff_path,
            {
                "job_id": context.config.job_id,
                "attempt_id": context.attempt_id,
                "completion_status": pub_handoff["terminal_status"],
                "source_fingerprint": fixture.snapshot,
                "outputs": {"publication.publish_handoff": {
                    "index_manifest": {"path": manifest_ref["path"], "sha256": manifest_ref["sha256"]},
                    "artifact": {"path": pub_handoff["artifact"]["path"], "sha256": pub_handoff["artifact"]["sha256"]},
                    "terminal_status": pub_handoff["terminal_status"],
                    "gaps": pub_handoff["gaps"],
                }},
                "artifacts": sorted(by_path.values(), key=lambda item: item["path"]),
            },
            target_snapshot=fixture.snapshot,
        )
    atomic_json(run_root / "data" / "jobs" / context.config.job_id / "latest.json", {
        "schema": "appsec-review/latest-handoff/1",
        "attempt_id": context.attempt_id,
        "handoff_path": handoff_path.relative_to(run_root).as_posix(),
        "handoff_sha256": file_sha256(handoff_path),
    })


def execute(fixture, transport, *, attempt=1, manifest_path=None, publish_handoff=False, **overrides):
    """``transport.outage``, if it has one, is what the provider does with the question whether it works."""
    def infer(request, *, timeout_seconds):
        if request.role != "provider-health":
            return transport(request, timeout_seconds=timeout_seconds)
        if outage := getattr(transport, "outage", None):
            raise outage
        return ModelResult({"schema": request.schema, "status": "OK"})

    context = context_for(fixture, attempt=attempt, manifest_path=manifest_path, **overrides)
    with publication_scope(context):
        result = build_job(infer=infer).execute(context)
    from appsec_review.runtime.artifacts import unit_step_dir
    assert not result["failed_units"], {
        unit: (unit_step_dir(context.attempt_root, unit) / "traceback.txt").read_text()
        for unit in result["failed_units"]
        if (unit_step_dir(context.attempt_root, unit) / "traceback.txt").is_file()
    } or result["failed_units"]
    if publish_handoff:
        _publish_accepted_handoff(fixture, context, result["outputs"])
    return result["outputs"]


def sql_row(outputs):
    rows = outputs["join.deterministic_join"]["joined"]["results"]
    return next(row for row in rows
                if row["component_id"] == "component:0001" and row["control_identity"].endswith(":V1.2.4"))


def test_real_job_calls_worker_and_blinded_reviewer_over_accepted_tagged_evidence(tmp_path):
    fixture = accepted_fixture(tmp_path, secrets=True)
    transport = ScriptedAssessment(retrieve=True)
    outputs = execute(fixture, transport, publish_handoff=True)
    row = sql_row(outputs)
    assert row["control_status"] == "not_satisfied"
    assert row["lead_eligible"] is True
    assert row["verification_status"] == "independently_assessed"
    assert row["evidence_used"] and row["obligations"]
    assert {request.role for request in transport.calls} == {"control_assessor", "independent_reviewer"}
    for request in transport.calls:
        serialized = json.dumps(request.task_input)
        assert builder.FIXTURE_SECRET not in serialized
        assert request.task_input["packages"][0]["assessment_mode"] == "assessment"
        if request.role == "independent_reviewer":
            assert "WORKER_ONLY_REASON" not in serialized
            assert not any("worker" in key for key in request.task_input)
    loaded = outputs["characterization.load_inputs"]
    assert any(component.get("routing_context") for component in loaded["components"])
    joined = outputs["join.deterministic_join"]["joined"]
    assert joined["accounting"]["exactly_once"] is True
    assert joined["accounting"]["selected"] == len(joined["results"])
    accepted = WorkbenchIndex(fixture.runs_dir, fixture.run_id).query(
        family="control-result", component="component:0001", control=row["control_identity"])
    assert accepted["assessment_mode"] == "assessment"
    assert any(item["record"]["lead_eligible"] for item in accepted["results"])
    manifest = outputs["publication.publish_indexes"]["manifest"]
    published = json.loads((fixture.run_root / manifest["path"]).read_text())
    assert published["configuration_sha256"] == file_sha256(
        fixture.run_root / "data" / "configuration" / "resolved.json")
    batches = outputs["verification.independent_review"]["batch_results"]
    assert sum(batch["metrics"]["model_calls"] for batch in batches) == len(transport.calls)
    assert all(batch["metrics"]["input_tokens_reported"] is None for batch in batches
               if batch["metrics"]["unknown_usage_attempts"])
    dispatched = {package["row_id"] for request in transport.calls if request.role == "control_assessor"
                  for package in request.task_input["packages"]}
    reviewed = {package["row_id"] for request in transport.calls if request.role == "independent_reviewer"
                for package in request.task_input["packages"]}
    assert {item["row_id"] for item in joined["results"] if item["worker_attempt_count"]} == dispatched
    assert {item["row_id"] for item in joined["results"] if item["reviewer_attempt_count"]} == reviewed
    report = json.loads((fixture.run_root / outputs["publication.publish_handoff"]["artifact"]["path"]).read_text())
    assert report["coverage"]["dispatched_rows"] == len(dispatched)
    assert report["coverage"]["independent_review_attempted_rows"] == len(reviewed)
    assert sum(batch["metrics"]["model_requested_retrievals"] for batch in batches) == sum(
        not request.transcript for request in transport.calls)
    from jsonschema import Draft202012Validator
    schema = json.loads((ROOT / "docs" / "schemas" / "owasp-workbench.schema.json").read_text())
    Draft202012Validator(schema).validate(joined)
    assert_adverse_downstream(fixture, row)


def test_answers_without_a_verdict_are_published_as_not_reviewed(tmp_path):
    fixture = accepted_fixture(tmp_path)
    transport = ScriptedAssessment(outcome="cannot_verify")
    outputs = execute(fixture, transport, publish_handoff=True)
    assert {request.role for request in transport.calls} == {"control_assessor"}
    asked = {item["obligation_id"] for request in transport.calls for package in request.task_input["packages"]
             for item in package["proof_obligations"] if item.get("supported")}
    report = json.loads((fixture.run_root / outputs["publication.publish_handoff"]["artifact"]["path"]).read_text())
    assert report["coverage"]["unreviewed_cannot_verify_obligations"] == len(asked) > 0
    assert report["coverage"]["independent_review_attempted_rows"] == 0
    assert sql_row(outputs)["control_status"] == "cannot_verify"


def assert_adverse_downstream(fixture, row, *, check_roles: bool = False):
    from appsec_review.retrieval import EntityKind
    from appsec_review.review.evidence import classify
    from appsec_review.review.models import Admissibility, Predicate
    from tests.test_owasp_downstream import project_and_assemble

    downstream = project_and_assemble(fixture)
    published_row = json.loads(json.dumps(row))
    leads = [lead for lead in downstream.collection.leads if lead.family == "owasp_control"]
    assert leads
    for lead in leads:
        assessment = lead.control_assessment
        failure = assessment["failure"]
        assert (lead.path, lead.start_line) == (failure["path"], failure["start_line"]) and lead.location_exact
        assert assessment["production_eligible"] and assessment["provisional"]
        assert assessment["control_status"] == "not_satisfied"
        # The lead tells its own failure; the rest of the control stays on the summary row.
        failed = [item for item in published_row["obligations"]
                  if item["obligation"]["obligation_id"] in failure["obligation_ids"]]
        assert failed and assessment["obligations"] == failed
        assert assessment["observations"] == [item for item in published_row["observations"]
                                              if item["obligation_id"] in failure["obligation_ids"]]
        assert all(set(item["limitations"]) <= set(assessment["limitations"]) for item in failed)
        assert assessment["disagreements"] == published_row["disagreements"]
        assert all(item["resolved"] for item in assessment["evidence"])
        package = next(package for package in downstream.assembly.packages
                       if package.kind == "finding_lead" and package.lead_ids == (lead.observation_id,))
        document = package.document()
        view = downstream.views[package.package_id].document
        assert document["lead_menu"][0]["control_assessment"] == assessment
        assert view["leads"][0]["control_assessment"] == assessment
        assert {item["source_identity"] for item in assessment["evidence"]} <= set(
            document["retrieval"]["entity_ids"])
        assert all(item["ref"] != lead.observation_id for item in view["source"])
    excerpt = downstream.core.read_excerpt(identity=fixture.ids["svc/api/handler.py"])
    assert "SELECT" in json.dumps(excerpt)
    for record in downstream.product_rows:
        for predicate in Predicate:
            assert classify(EntityKind.PRECOMPUTED_FACT, predicate, tuple(Predicate),
                            fact_payload=record["payload"]) is Admissibility.INDIRECT
    assert classify(EntityKind.SOURCE_FILE, Predicate.AFFECTED_CONSTRUCT,
                    tuple(Predicate)) is Admissibility.INDIRECT
    if check_roles:
        assert_roles_receive_control_context(fixture, downstream, package.package_id, row["control_identity"])
    return downstream


def assert_roles_receive_control_context(fixture, downstream, package_id, control_identity):
    from tests.test_owasp_downstream import run_review_roles

    delivered = run_review_roles(fixture, downstream, package_id=package_id)
    expected_roles = {"red_team_analyst", "blue_team_refuter", "independent_verifier"}
    assert expected_roles <= {request.role for request in delivered.requests}
    for request in delivered.requests:
        if request.role in expected_roles:
            serialized = json.dumps(request.task_input)
            assert control_identity in serialized
            assert "control_assessment" in serialized
            assert delivered.source_identity in serialized
    assert any(request.role == "independent_verifier" and request.transcript and
               delivered.source_identity in json.dumps(request.transcript)
               for request in delivered.requests)


def test_benign_source_is_scoped_counterevidence_not_component_safety(tmp_path):
    fixture = accepted_fixture(tmp_path, source=(
        "def get(q):\n    import db\n"
        "    result = db.execute('SELECT name FROM users WHERE id = ?', (q,))\n    return result\n"))
    outputs = execute(fixture, ScriptedAssessment(outcome="satisfied"), publish_handoff=True)
    row = sql_row(outputs)
    assert row["control_status"] == "satisfied"
    assert row["verification_status"] == "independently_assessed"
    assert row["lead_eligible"] is False
    assert row["coverage_completeness"] == "scoped"
    assert any(item["control_status"] == "cannot_verify" for item in
               outputs["join.deterministic_join"]["joined"]["results"])
    assert all(item["obligation"]["scope"] for item in row["obligations"])
    from tests.test_owasp_downstream import project_and_assemble
    downstream = project_and_assemble(fixture)
    assert not any(lead.family == "owasp_control" for lead in downstream.collection.leads)
    effective = [
        entry["control_assessment"]
        for package in downstream.assembly.packages for entry in package.document()["context"]
        if entry["role"] == "control_context" and entry["control_assessment"]["control_status"] == "satisfied"
    ]
    assert effective and all(not assessment["lead_eligible"] for assessment in effective)
    # The package carries a short form; its reference leads to the whole row with every obligation.
    for assessment in effective:
        reference = assessment["workbench_reference"]
        assert file_sha256(fixture.run_root / reference["path"]) == reference["sha256"]
        records = json.loads((fixture.run_root / reference["path"]).read_text())["records"]
        [full] = [record for record in records if record["row_id"] == reference["row_id"]]
        assert full["row_id"] == row["row_id"]
        assert full["obligations"] == json.loads(json.dumps(row["obligations"]))
    assert any(entry["control_assessment"]["control_status"] == "satisfied"
               for view in downstream.views.values() for entry in view.document["other_context"]
               if entry.get("role") == "control_context")


def test_independent_disagreement_stays_visible_and_provisional(tmp_path):
    fixture = accepted_fixture(tmp_path)
    row = sql_row(execute(fixture, ScriptedAssessment(reviewer_outcome="satisfied"), publish_handoff=True))
    assert row["control_status"] == "not_satisfied"
    assert row["verification_status"] == "dissent"
    assert row["disagreements"]
    assert row["observations"][0]["state"] == "awaiting_independent_verification"
    assert row["observations"][0]["state"] != "confirmed"
    assert_adverse_downstream(fixture, row)


@pytest.mark.parametrize("field,value", [
    ("run_id", "2020-01-01-0001"), ("target_snapshot", "target-sha256:" + "0" * 64),
    ("component_id", "component:0002"), ("build_unit_id", "build_unit:unrelated"),
    ("content_sha256", "0" * 64), ("source_identity", "asr:source_file:" + "0" * 64),
])
def test_real_job_denies_invalid_typed_citations(tmp_path, field, value):
    fixture = accepted_fixture(tmp_path)
    transport = ScriptedAssessment(corrupt=lambda ref, _package, _request: ref.update({field: value}))
    row = sql_row(execute(fixture, transport))
    assert row["control_status"] == "cannot_verify"
    assert row["lead_eligible"] is False
    assert row["gaps"] and row["obligations"][0]["citation_checks"]
    assert all(check["resolution"] == "rejected" for obligation in row["obligations"]
               for check in obligation["citation_checks"])


@pytest.mark.parametrize("error", [
    TimeoutError("scripted timeout"),
    ProviderError("scripted provider outage"),
    ModelOutputError("scripted malformed response"),
])
def test_provider_and_output_failure_are_named_gaps_not_results(tmp_path, error):
    fixture = accepted_fixture(tmp_path)
    transport = ScriptedAssessment(error=error)
    outputs = execute(fixture, transport)
    row = sql_row(outputs)
    assert row["control_status"] == "cannot_verify" and row["lead_eligible"] is False
    assert any("timeout" in gap or "invalid_or_provider_error" in gap for gap in row["gaps"])
    assert sum(item["metrics"]["model_calls"] for item in
               outputs["verification.independent_review"]["batch_results"]) == len(transport.calls)


def test_resume_reuses_only_verified_content_bound_model_receipts(tmp_path):
    fixture = accepted_fixture(tmp_path)
    transport = ScriptedAssessment()
    first = execute(fixture, transport)
    initial_calls = len(transport.calls)
    second = execute(fixture, transport, attempt=2)
    assert initial_calls > 0 and len(transport.calls) == initial_calls
    before, after = sql_row(first), sql_row(second)
    assert before["execution_completion"] == "succeeded"
    assert after["execution_completion"] == "reused"
    assert {key: value for key, value in before.items()
            if key not in {"execution_completion", "worker_attempt_count", "reviewer_attempt_count"}} == {
        key: value for key, value in after.items()
        if key not in {"execution_completion", "worker_attempt_count", "reviewer_attempt_count"}}
    assert all(batch["metrics"]["model_calls"] == 0 for batch in
               second["verification.independent_review"]["batch_results"])
    assert any(batch["metrics"]["reused_model_results"] for batch in
               second["verification.independent_review"]["batch_results"])


def test_explicit_mode_does_not_autoselect_qualification_input(tmp_path):
    fixture = accepted_fixture(tmp_path)
    fixture_input = fixture.run_root / "data" / "inputs" / "owasp-workbench.json"
    fixture_input.parent.mkdir(parents=True)
    fixture_input.write_text('{"schema":"appsec-review/owasp-workbench-input/1"}')
    transport = ScriptedAssessment()
    context = context_for(fixture)
    with publication_scope(context):
        result = build_job(infer=transport).execute(context)
    assert "characterization.load_inputs" in result["failed_units"]
    assert not transport.calls


def test_batch_cap_accounts_for_every_unlaunched_row_and_unknown_usage(tmp_path):
    from tests.test_owasp_proof_procedures import PASSWORD, SQL
    fixture = accepted_fixture(tmp_path, source=SQL + "\n" + PASSWORD)
    transport = ScriptedAssessment(usage=False)
    outputs = execute(fixture, transport, max_batches=1, max_batch_size=1)
    joined = outputs["join.deterministic_join"]["joined"]
    assert joined["accounting"]["exactly_once"] is True
    capped = [row for row in joined["results"] if any("max_batches cap" in gap for gap in row["gaps"])]
    assert capped and all(not row["lead_eligible"] for row in capped)
    assert all(row["execution_completion"] == "not_dispatched" and row["worker_attempt_count"] == 0
               for row in capped)
    assert all(outputs[f"validation.{cell}"]["failed_batch_count"] == 0
               for cell in ("cell_01", "cell_02", "cell_03", "cell_04"))
    for batch in outputs["verification.independent_review"]["batch_results"]:
        if batch["metrics"]["model_calls"]:
            assert batch["metrics"]["input_tokens_reported"] is None
            assert batch["metrics"]["output_tokens_reported"] is None


def test_authentic_unrelated_evidence_cannot_prove_the_named_subject(tmp_path):
    fixture = accepted_fixture(
        tmp_path,
        extra_files={"svc/api/util.py": ("Python", "def validate_password(password):\n    return len(password) >= 12\n")},
    )

    from appsec_review.owasp_workbench.evidence import EvidenceResolver
    from appsec_review.retrieval import RetrievalCore
    from appsec_review.review.scope import accept_manifest

    other_ref = EvidenceResolver(
        RetrievalCore(fixture.runs_dir, fixture.run_id),
        accept_manifest(fixture.run_root),
    ).materialize(fixture.ids["svc/api/util.py"], component_id="component:0001")["reference"]

    def unrelated(reference, package, _request):
        del package, _request
        reference.clear()
        reference.update(deepcopy(other_ref))

    row = sql_row(execute(fixture, ScriptedAssessment(corrupt=unrelated)))
    assert row["control_status"] == "cannot_verify" and not row["lead_eligible"]
    checks = [check for item in row["obligations"] for check in item["citation_checks"]]
    assert checks and all(check["resolution"] == "resolved" and not check["subject_binding"] for check in checks)
    assert any("named subject" in gap for gap in row["gaps"])


@pytest.mark.parametrize("damage", ["missing", "span", "publication"])
def test_missing_out_of_span_and_stale_citations_are_not_results(tmp_path, damage):
    fixture = accepted_fixture(tmp_path)

    def corrupt(reference, _package, _request):
        if damage == "missing":
            reference.clear()
        elif damage == "span":
            reference["locator"]["lines"] = [999, 1000]
        else:
            reference["publication"]["sha256"] = "0" * 64

    row = sql_row(execute(fixture, ScriptedAssessment(corrupt=corrupt)))
    assert row["control_status"] == "cannot_verify" and not row["lead_eligible"]
    assert row["gaps"]


def test_out_of_scope_expansion_is_denied_and_counted(tmp_path):
    fixture = accepted_fixture(tmp_path)
    transport = ScriptedAssessment(retrieve=True, retrieval_identity="asr:source_file:" + "0" * 64)
    outputs = execute(fixture, transport)
    followups = [request for request in transport.calls if request.transcript]
    assert followups
    assert all("denied" in request.transcript[-1]["evidence"][0] for request in followups)
    assert sum(batch["metrics"]["retrieval"]["denials"]
               for batch in outputs["verification.independent_review"]["batch_results"]) > 0


def test_disabled_and_unsupported_transport_fail_before_inference(tmp_path):
    fixture = accepted_fixture(tmp_path)
    transport = ScriptedAssessment()
    with pytest.raises(ValueError, match="disabled"):
        build_job(infer=transport).execute(context_for(fixture, enabled=False))
    context = context_for(fixture, attempt=2)
    settings = deepcopy(dict(context.config.settings))
    settings["model"]["provider"] = "not-a-transport"
    with pytest.raises(ValueError, match="unsupported OWASP inference transport"):
        build_job(infer=transport).execute(replace(context, config=replace(context.config, settings=settings)))
    assert not transport.calls


def test_qualification_is_explicit_and_never_eligible(tmp_path):
    fixture = accepted_fixture(tmp_path)
    context = context_for(fixture, mode="qualification")
    settings = deepcopy(dict(context.config.settings))
    settings["model"]["enabled"] = False
    settings["models"][settings["reviewer_profile"]]["enabled"] = False
    context = replace(context, config=replace(context.config, settings=settings))
    from tests.test_owasp_workbench import component
    atomic_json(fixture.run_root / "data" / "inputs" / "owasp-workbench.json", {
        "schema": "appsec-review/owasp-workbench-input/1",
        "components": [component("qualification", ["server", "api"])], "evidence": [],
        "retrieval_manifest": {"fixture": "explicit synthetic qualification"},
    })
    transport = ScriptedAssessment()
    with publication_scope(context):
        result = build_job(infer=transport).execute(context)
    assert not result["failed_units"]
    _publish_accepted_handoff(fixture, context, result["outputs"])
    assert not transport.calls
    rows = result["outputs"]["join.deterministic_join"]["joined"]["results"]
    assert rows and all(row["assessment_mode"] == "qualification" and not row["lead_eligible"] for row in rows)
    query = WorkbenchIndex(fixture.runs_dir, fixture.run_id).query(family="control-result")
    assert query["assessment_mode"] == "qualification"
    assert all(not item["record"]["lead_eligible"] for item in query["results"])
    from tests.test_owasp_downstream import project_and_assemble
    downstream = project_and_assemble(fixture)
    assert not any(lead.family == "owasp_control" for lead in downstream.collection.leads)


def test_assumed_material_prerequisites_cannot_create_adverse_control_result(tmp_path):
    fixture = accepted_fixture(tmp_path)
    row = sql_row(execute(fixture, ScriptedAssessment(assumptions=["The query parameter is attacker-controlled."])))
    assert row["control_status"] == "cannot_verify" and not row["lead_eligible"]
    assert any("material prerequisites" in gap for gap in row["gaps"])


def test_unrelated_manifest_republication_does_not_repeat_model_work(tmp_path):
    fixture = accepted_fixture(tmp_path)
    transport = ScriptedAssessment()
    before = execute(fixture, transport)
    initial_calls = len(transport.calls)
    manifest = fixture.run_root / "jobs" / "job_review_data_indexing" / "default" / "attempt_0001" / "out" / "index_manifest" / "index-manifest.json"
    document = json.loads(manifest.read_text())
    document["publication_note"] = "Unrelated inventory bookkeeping; accepted source and routing are unchanged."
    document.pop("content_sha256")
    document["content_sha256"] = hashlib.sha256(canonical_json(document)).hexdigest()
    renewed = manifest.with_name("renewed.json")
    atomic_json(renewed, document)
    after = execute(fixture, transport, attempt=2, manifest_path=renewed)
    assert initial_calls > 0 and len(transport.calls) == initial_calls
    assert sql_row(after)["control_status"] == sql_row(before)["control_status"]
    assert sql_row(after)["execution_completion"] == "reused"
    assert {ref["publication"]["manifest_sha256"] for ref in sql_row(after)["evidence_used"]} == {
        file_sha256(renewed)}


def test_actual_malformed_model_proposal_is_an_explicit_unresolved_gap(tmp_path):
    class Malformed(ScriptedAssessment):
        def __call__(self, request, *, timeout_seconds):
            super().__call__(request, timeout_seconds=timeout_seconds)
            return ModelResult({"schema": TURN_SCHEMA, "action": "final", "results": []})

    fixture = accepted_fixture(tmp_path)
    transport = Malformed()
    row = sql_row(execute(fixture, transport))
    assert transport.calls and row["control_status"] == "cannot_verify" and not row["lead_eligible"]
    assert any("invalid_or_provider_error" in gap for gap in row["gaps"])


@pytest.mark.parametrize("budget", ["max_input_tokens", "max_output_tokens"])
def test_model_budget_exhaustion_cannot_simulate_assessment(tmp_path, budget):
    class Truncated(ScriptedAssessment):
        def __call__(self, request, *, timeout_seconds):
            result = super().__call__(request, timeout_seconds=timeout_seconds)
            return replace(result, proposal={**result.proposal, "results": []})

    fixture = accepted_fixture(tmp_path)
    profile = dict(_base_app_config().job("job_owasp_control_assessment").settings["model"])
    profile[budget] = 1
    transport = Truncated()  # a complete answer over the output limit is kept
    outputs = execute(fixture, transport, model=profile, max_batches=256)
    row = sql_row(outputs)
    assert row["control_status"] == "cannot_verify" and not row["lead_eligible"]
    if budget == "max_input_tokens":
        assert not any(request.role == "control_assessor" for request in transport.calls)
        assert any("input_budget" in gap for gap in row["gaps"])
    else:
        assert any(request.role == "control_assessor" for request in transport.calls)
        assert any("model_token_cap" in gap or "invalid_or_provider_error" in gap for gap in row["gaps"])


def test_retry_accounts_for_failed_attempt_and_success_without_hiding_unknown_usage(tmp_path):
    class RetryOnce(ScriptedAssessment):
        def __call__(self, request, *, timeout_seconds):
            self.error = TimeoutError("first worker attempt timed out") if not self.calls else None
            return super().__call__(request, timeout_seconds=timeout_seconds)

    fixture = accepted_fixture(tmp_path)
    transport = RetryOnce()
    outputs = execute(fixture, transport, retries=1)
    row = sql_row(outputs)
    assert row["control_status"] == "not_satisfied"
    attempts = [attempt for batch in outputs["verification.independent_review"]["batch_results"]
                for attempt in batch["metrics"]["attempts"]]
    assert len(attempts) == len(transport.calls)
    assert any(attempt["outcome"] == "timeout" and attempt["retry"] == 0 for attempt in attempts)
    assert any(attempt["outcome"] == "succeeded" and attempt["retry"] == 1 for attempt in attempts)
    assert any(batch["metrics"]["unknown_usage_attempts"] and
               batch["metrics"]["input_tokens_reported"] is None
               for batch in outputs["verification.independent_review"]["batch_results"])


def test_partial_resume_reuses_worker_but_performs_missing_independent_review(tmp_path):
    class ReviewerOutage(ScriptedAssessment):
        failed = 0

        def __call__(self, request, *, timeout_seconds):
            self.error = None
            if request.role == "independent_reviewer" and self.failed < 2:   # the first ask and the second one
                self.failed += 1
                self.error = TimeoutError("reviewer unavailable")
            return super().__call__(request, timeout_seconds=timeout_seconds)

    fixture = accepted_fixture(tmp_path)
    transport = ReviewerOutage()
    before = execute(fixture, transport)
    calls = len(transport.calls)
    assert sql_row(before)["verification_status"] == "pending"
    after = execute(fixture, transport, attempt=2)
    assert len(transport.calls) == calls + 1
    assert transport.calls[-1].role == "independent_reviewer"
    assert sql_row(after)["execution_completion"] == "reused"
    assert sql_row(after)["verification_status"] == "independently_assessed"
    assert before["join.deterministic_join"]["joined"]["accounting"] == after[
        "join.deterministic_join"]["joined"]["accounting"]


def test_a_control_without_an_answer_is_named_once_for_the_final_report(tmp_path):
    transport = ScriptedAssessment(error=ProviderError("scripted outage", code="upstream_error"))
    outputs = execute(accepted_fixture(tmp_path), transport)
    recorded = [SimpleNamespace(**gap) for gap in outputs["join.deterministic_join"]["gaps"]]
    name, = unanswered_packages({"job_owasp_control_assessment": recorded})["job_owasp_control_assessment"]
    assert name.startswith("component ") and "V1.2.4" in name


def test_a_provider_that_dies_before_the_review_stops_the_job_and_the_restart_asks_only_the_reviewer(tmp_path):
    class ReviewerDown(ScriptedAssessment):
        outage = ProviderError("scripted outage", code="upstream_error")

        def __call__(self, request, *, timeout_seconds):
            self.error = self.outage if request.role == "independent_reviewer" else None
            return super().__call__(request, timeout_seconds=timeout_seconds)

    fixture = accepted_fixture(tmp_path)
    transport = ReviewerDown()
    with pytest.raises(AssertionError, match="within inference.provider_wait_seconds"):
        execute(fixture, transport)
    assert [request.role for request in transport.calls] == ["control_assessor", "independent_reviewer"]
    transport.outage = None
    row = sql_row(execute(fixture, transport, attempt=2))
    assert [request.role for request in transport.calls[2:]] == ["independent_reviewer"]
    assert row["verification_status"] == "independently_assessed"


@pytest.mark.parametrize("change", ["model", "guidance"])
def test_model_or_guidance_policy_change_invalidates_actual_model_receipts(tmp_path, monkeypatch, change):
    from appsec_review.owasp_workbench import assessment

    fixture = accepted_fixture(tmp_path)
    transport = ScriptedAssessment()
    execute(fixture, transport)
    calls = len(transport.calls)
    overrides = {}
    if change == "model":
        profile = dict(_base_app_config().job("job_owasp_control_assessment").settings["model"])
        profile["model"] = "changed-scripted-model"
        overrides["model"] = profile
    else:
        compose = assessment.compose

        def changed_guidance(*args, **kwargs):
            kwargs["task"] = {**kwargs["task"], "question": kwargs["task"]["question"] + " Resolve every named site."}
            return compose(*args, **kwargs)

        monkeypatch.setattr(assessment, "compose", changed_guidance)
    outputs = execute(fixture, transport, attempt=2, **overrides)
    assert len(transport.calls) > calls
    if change == "model":
        assert all(request.model == "changed-scripted-model" for request in transport.calls[calls:])
        assert all(request.role == "control_assessor" for request in transport.calls[calls:])
    else:
        assert {request.role for request in transport.calls[calls:]} == {
            "control_assessor", "independent_reviewer"}
    assert outputs["join.deterministic_join"]["joined"]["accounting"]["exactly_once"]


def test_runtime_obligations_stay_unresolved_even_when_dynamic_is_authorized(tmp_path):
    # T-5008: the mobile class comes from the collation tags (component:android-mobile, target:mobile),
    # not from a manifest path.
    fixture = accepted_fixture(tmp_path, facets="android", extra_files={
        "native/app.kt": ("Kotlin", "class App\n"),
        "native/AndroidManifest.xml": ("XML", "<manifest package=\"example.fixture\" />\n"),
    })
    outputs = execute(fixture, ScriptedAssessment(), dynamic_authorized=True)
    rows = outputs["join.deterministic_join"]["joined"]["results"]
    row = next(row for row in rows if row["component_id"] == "component:0002"
               and row["control_identity"] == "MASVS:2.1.0:MASVS-NETWORK-1")
    assert row["applicability"] == "unsupported_missing_evidence"
    assert row["control_status"] == "not_assessed" and not row["lead_eligible"]
    assert row["coverage_completeness"] == "unresolved"
    assert any("runtime" in gap or "adapter" in gap for gap in row["gaps"])


def test_configured_source_cap_survives_publication_and_projection(tmp_path):
    fixture = accepted_fixture(tmp_path, source=(
        "import db\ndef get(q):\n    return db.raw('SELECT name FROM users WHERE id = ' + q)\n" +
        "# accepted source context\n" * 140))
    outputs = execute(fixture, ScriptedAssessment(), max_source_lines=200, publish_handoff=True)
    manifest = outputs["publication.publish_indexes"]["manifest"]
    assert json.loads((fixture.run_root / manifest["path"]).read_text())["assessment_bounds"] == {
        "max_source_lines": 200}
    row = sql_row(outputs)
    assert row["control_status"] == "not_satisfied"
    assert_adverse_downstream(fixture, row)


def test_verification_skips_independent_reviewer_when_worker_proposal_is_none(tmp_path, monkeypatch):
    import appsec_review.jobs.job_owasp_control_assessment.job as owasp_job
    from appsec_review.interchange import ProducerStatus

    resolver_units: list[str] = []
    orig_resolver = owasp_job._resolver

    def tracked_resolver(unit):
        resolver_units.append(unit.unit_id)
        return orig_resolver(unit)

    monkeypatch.setattr(owasp_job, "_resolver", tracked_resolver)
    class WorkerTimeout(ScriptedAssessment):
        def __call__(self, request, *, timeout_seconds):
            self.calls.append(request)
            if request.role == "control_assessor":
                raise TimeoutError("worker timed out")
            raise AssertionError("independent_reviewer must not be dispatched when worker proposal is None")

    fixture = accepted_fixture(tmp_path)
    transport = WorkerTimeout()
    outputs = execute(fixture, transport, publish_handoff=True)
    assert transport.calls and all(req.role == "control_assessor" for req in transport.calls)
    assert "verification.independent_review" not in resolver_units
    verify_out = outputs["verification.independent_review"]
    assert verify_out["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS
    dispatched_batches = [
        batch for batch in verify_out["batch_results"]
        if batch.get("worker", {}).get("status") != "not_dispatched"
    ]
    assert dispatched_batches
    assert all(
        batch["independent_review"] == {"status": "not_dispatched", "proposal": None, "attempts": []}
        for batch in dispatched_batches
    )
    row = sql_row(outputs)
    assert row["control_status"] == "cannot_verify"
    assert row["execution_completion"] == "timeout"
    assert row["verification_status"] == "pending"
    assert row["reviewer_attempt_count"] == 0
    assert "worker: timeout" in row["gaps"] and "reviewer: not_dispatched" in row["gaps"]
    guidance = outputs["publication.publish_indexes"]["invocation_guidance"]
    assert guidance and all(set(roles) == {"control_assessor"} for roles in guidance.values())


def test_verification_reviews_only_batches_with_worker_proposal(tmp_path):
    class MixedWorker(ScriptedAssessment):
        def __init__(self):
            super().__init__(outcome="not_satisfied")
            self.failed_rows = None

        def __call__(self, request, *, timeout_seconds):
            rows = [package["row_id"] for package in request.task_input["packages"]]
            if request.role == "control_assessor" and self.failed_rows in (None, rows):
                self.failed_rows = rows
                self.calls.append(request)
                raise TimeoutError("first batch worker timed out")
            return super().__call__(request, timeout_seconds=timeout_seconds)

    fixture = accepted_fixture(
        tmp_path,
        source=(
            "import db\n"
            "def validate_password(password):\n"
            "    return len(password) >= 6\n"
            "def get(q):\n"
            "    return db.raw('SELECT name FROM users WHERE id = ' + q)\n"
        ),
    )
    transport = MixedWorker()
    outputs = execute(fixture, transport, max_batch_size=1)
    batches = [
        batch for batch in outputs["verification.independent_review"]["batch_results"]
        if batch.get("worker", {}).get("status") != "not_dispatched"
    ]
    timed_out = [batch for batch in batches if batch["worker"]["status"] == "timeout"]
    succeeded = [batch for batch in batches if batch["worker"]["status"] == "succeeded"]
    assert timed_out and succeeded
    assert all(
        batch["independent_review"] == {"status": "not_dispatched", "proposal": None, "attempts": []}
        for batch in timed_out
    )
    assert all(batch["independent_review"]["status"] == "succeeded" for batch in succeeded)
    assert sum(req.role == "independent_reviewer" for req in transport.calls) == len(succeeded)
