"""T-5153/5154/5155: real bounded assessment and source-bound prerequisite acceptance."""
from copy import deepcopy
from functools import partial
from itertools import count
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.inference import ModelResult
from appsec_review.jobs.job_owasp_control_assessment import job
from appsec_review.owasp_workbench import assessment
from appsec_review.owasp_workbench.engine import deterministic_join, extract_verified_control_gaps
from appsec_review.owasp_workbench.evidence import component_evidence
from appsec_review.owasp_workbench.obligations import PROCEDURES
from tests.unit.job_owasp_control_assessment.test_subject_acceptance import (
    SQL, package_for, proposal_for,
)
from tests.unit.job_owasp_control_assessment.support import _base_app_config


ROOT = Path(__file__).resolve().parents[3]
PROFILE = {"provider": "offline-test", "model": "inert", "reasoning": "low", "retries": 1,
           "timeout_seconds": 5, "max_input_tokens": 20000, "max_output_tokens": 5000}
REVIEWER = {**PROFILE, "model": "inert-reviewer"}
BATCH = {"batch_id": "audit", "fingerprint": "audit", "assignment": {"persona": "api_web"}}


def assessment_package(evidence, rule=PROCEDURES[0], row_id="row"):
    value = package_for(evidence, rule)
    return {**value, "row_id": row_id, "package_id": row_id, "evidence_references": [evidence],
            "expansion_identities": [evidence["reference"]["source_identity"]]}


def unknown_turn(request):
    return {"schema": assessment.TURN_SCHEMA, "action": "final", "results": [
        {"row_id": row["row_id"], "obligations": [
            {"obligation_id": item["obligation_id"], "subject_id": item["subject_id"],
             "outcome": "cannot_verify", "rationale": "No decisive evidence.", "supporting": [],
             "contradictory": [], "assumptions": [], "evidence_requests": ["Resolve provenance."],
             "hypotheses": [], "limitations": []}
            for item in row["proof_obligations"] if item.get("supported")]}
        for row in request.task_input["packages"]]}


@pytest.mark.parametrize("field", ["row_id", "obligation_id", "subject_id", "outcome", "severity"])
@pytest.mark.parametrize("bad", [[], {}, None, True], ids=["array", "object", "null", "boolean"])
def test_malformed_final_fields_use_bounded_retry(accepted, settings, tmp_path, field, bad):
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    calls = []

    def infer(request, *, timeout_seconds):
        calls.append(request)
        proposal = unknown_turn(request)
        if len(calls) == 1:
            row = proposal["results"][0]
            if field == "row_id":
                row[field] = bad
            elif field == "severity":
                row["obligations"][0]["hypotheses"] = [
                    {"mechanism": "Synthetic hypothesis.", "severity": bad, "ship_blocking": False}]
            else:
                row["obligations"][0][field] = bad
        return ModelResult(proposal)

    result = assessment.investigate(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[assessment_package(evidence)],
        role="control_assessor", profile=PROFILE, settings=settings, resolver=boundary.resolver, infer=infer)
    assert len(calls) == 2 and result["status"] == "succeeded"
    assert result["attempts"][0]["error_class"] == "ModelOutputError"
    assert result["attempts"][0]["error"]
    assert result["attempts"][1]["outcome"] == "succeeded"


@pytest.mark.parametrize("bad_query", [
    {"source_identity": [], "locator": None},
    {"source_identity": "source", "locator": []},
    {"source_identity": "source", "locator": {"kind": "source", "lines": [True, 1]}},
], ids=["identity-array", "locator-array", "locator-invalid-span"])
def test_malformed_retrieval_fields_use_same_retry(accepted, settings, tmp_path, bad_query):
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    calls = []

    def infer(request, *, timeout_seconds):
        calls.append(request)
        return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "retrieve", "requests": [bad_query]}
                           if len(calls) == 1 else unknown_turn(request))

    result = assessment.investigate(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[assessment_package(evidence)],
        role="control_assessor", profile=PROFILE, settings=settings, resolver=boundary.resolver, infer=infer)
    assert result["status"] == "succeeded" and len(calls) == 2
    assert calls[1].transcript == ()
    assert result["attempts"][0]["error_class"] == "ModelOutputError"
    assert result["retrieval_requests"] == 0


@pytest.mark.parametrize("field,bad", [("locator", []), ("source_identity", []),
                                      ("locator", {"kind": "source", "lines": [1, False]})],
                         ids=["locator-array", "identity-array", "boolean-line"])
def test_malformed_citation_fields_retry_before_resolution(accepted, settings, tmp_path, field, bad):
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    calls = []

    def infer(request, *, timeout_seconds):
        calls.append(request)
        proposal = unknown_turn(request)
        reference = deepcopy(evidence["reference"])
        if len(calls) == 1:
            reference[field] = bad
        proposal["results"][0]["obligations"][0]["supporting"] = [reference]
        return ModelResult(proposal)

    result = assessment.investigate(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[assessment_package(evidence)],
        role="control_assessor", profile=PROFILE, settings=settings, resolver=boundary.resolver, infer=infer)
    assert result["status"] == "succeeded" and len(calls) == 2
    assert result["attempts"][0]["error_class"] == "ModelOutputError"
    assert result["proposal"]["results"][0]["obligations"][0]["supporting"] == [evidence["reference"]]


def test_exhausted_malformed_output_keeps_reason_and_successful_sibling(accepted, settings, tmp_path):
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = assessment_package(evidence)
    calls = []

    def infer(request, *, timeout_seconds):
        calls.append(request)
        return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "final",
                            "results": [{"row_id": [], "obligations": []}]})

    result = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[package], settings=settings,
        worker_profile=PROFILE, reviewer_profile=REVIEWER, fallback_profile=PROFILE, resolver=boundary.resolver, infer=infer,
        independent=False)
    [row] = result["results"]
    assert len(calls) == 2 and row["status"] == "cannot_verify"
    assert row["execution_completion"] == "invalid_or_provider_error"
    assert any("row_id" in gap and "string" in gap for gap in row["gaps"])
    assert all(item["error_class"] == "ModelOutputError" for item in result["worker"]["attempts"])
    # A subsequent batch in the same cell can still return a valid result, without the prior exception.
    good = assessment.investigate(
        repository_root=ROOT, run_root=tmp_path, batch={**BATCH, "batch_id": "sibling"},
        packages=[package], role="control_assessor", profile=PROFILE, settings=settings,
        resolver=boundary.resolver, infer=lambda request, **_: ModelResult(unknown_turn(request)))
    assert good["status"] == "succeeded"


def test_real_cell_keeps_completed_batches_after_later_malformed_output(accepted, tmp_path, monkeypatch):
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    configured = deepcopy(dict(_base_app_config().job("job_owasp_control_assessment").settings))
    configured["review_flow"] = "direct"
    configured["model"] = {**configured["model"], **PROFILE}
    batches = [{**BATCH, "batch_id": f"batch-{index}"} for index in range(5)]
    packages = {batch["batch_id"]: [assessment_package(evidence, row_id=f"row-{index}")]
                for index, batch in enumerate(batches)}
    outputs = {"batching.partition_work": {"work": {"batches": batches}},
               "batching.build_packages": {"packages": packages}}
    # Inject accepted storage at the factory seam; the actual evidence resolver and cell execute below.
    monkeypatch.setattr(job, "_resolver", lambda _: boundary.resolver)
    calls = []

    def infer(request, **_):
        calls.append(request)
        proposal = unknown_turn(request)
        if request.task_input["packages"][0]["row_id"] == "row-4":
            proposal["results"][0]["row_id"] = []
        return ModelResult(proposal)

    unit = SimpleNamespace(
        job=SimpleNamespace(config=SimpleNamespace(settings=configured), repository_root=ROOT,
                            run_root=tmp_path, run_id="unit-run", attempt_id="attempt"),
        unit_id="validation.cell_01", output=outputs.__getitem__)
    handler = next(item.handler for item in job.build_job(infer=infer).units if item.unit_id == unit.unit_id)
    result = handler(unit)
    assert len(calls) == 3
    assert result["terminal_status"] == "COMPLETED_WITH_GAPS" and result["failed_batch_count"] == 1
    first, second = result["batch_results"]
    assert first["terminal_state"] == "succeeded" and first["results"][0]["row_id"] == "row-0"
    assert second["terminal_state"] == "failed" and second["results"][0]["row_id"] == "row-4"
    assert any("row_id" in gap for gap in second["results"][0]["gaps"])


def test_split_rows_count_only_actual_dispatch_and_reuse(accepted, settings, tmp_path):
    from dataclasses import replace

    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    huge, small = [assessment_package(evidence, row_id=f"row-{n}") for n in range(2)]
    huge["control"]["text"] = "x" * 100000
    calls = []

    def infer(request, *, timeout_seconds):
        calls.append(request)
        return ModelResult(unknown_turn(request))

    arguments = dict(repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[huge, small],
                     settings=replace(settings, cannot_verify_review_share=1.0), worker_profile=PROFILE, reviewer_profile=REVIEWER,
                     resolver=boundary.resolver, infer=infer)
    result = assessment.run_batch(**arguments)
    assert [(request.role, [row["row_id"] for row in request.task_input["packages"]]) for request in calls] == [
        ("control_assessor", ["row-1"]), ("independent_reviewer", ["row-1"])]
    first, second = result["results"]
    assert first["execution_completion"] == "input_budget"
    assert first["verification_status"] == "pending"
    assert (first["worker_attempt_count"], first["reviewer_attempt_count"]) == (0, 0)
    assert (second["worker_attempt_count"], second["reviewer_attempt_count"]) == (1, 1)
    again = assessment.run_batch(**arguments)
    assert len(calls) == 2
    assert again["results"][1]["execution_completion"] == "reused"
    assert all(row["worker_attempt_count"] == row["reviewer_attempt_count"] == 0 for row in again["results"])


def test_deadline_before_transport_does_not_count_as_dispatch(accepted, settings, tmp_path, monkeypatch):
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    monkeypatch.setattr(assessment, "Execution", partial(assessment.Execution, clock=partial(next, count(0, 50))))
    calls = []

    def infer(request, **_):
        calls.append(request)
        return ModelResult(unknown_turn(request))

    result = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[assessment_package(evidence)],
        settings=settings, worker_profile=PROFILE, reviewer_profile=REVIEWER, resolver=boundary.resolver,
        infer=infer, independent=False)
    [row] = result["results"]
    assert not calls and not result["worker"]["attempts"][0]["dispatched"]
    assert row["execution_completion"] == "execution_deadline"
    assert row["worker_attempt_count"] == row["reviewer_attempt_count"] == result["metrics"]["model_calls"] == 0


COPY = "void copy(char *s) {\n char b[8]; strcpy(b,s);\n}\n"
CALLER = "void serve(int fd) {\n char in[32]; recv(fd,in,sizeof(in),0);\n copy(in);\n}\n"
RULE = next(rule for rule in PROCEDURES if rule.control == "V1.4.1")


def prerequisite_fixture(accepted, settings, *, caller=CALLER, primary_source=COPY):
    boundary = accepted({"copy.c": primary_source, "caller.c": caller},
                        languages={"copy.c": "C", "caller.c": "C"})
    evidence, _ = component_evidence(boundary.resolver, "api", boundary.files, settings)
    primary = next(item for item in evidence if item["reference"]["locator"]["path"] == "copy.c")
    context = boundary.resolver.materialize(boundary.files[1].identity, component_id="api")
    package = assessment_package(primary, RULE)
    package["evidence_references"].append(context)
    package["expansion_identities"].append(context["reference"]["source_identity"])
    return boundary, primary, context, package


@pytest.mark.parametrize("outcome", ["satisfied", "not_satisfied"])
@pytest.mark.parametrize("reverse", [False, True], ids=["primary-first", "context-first"])
@pytest.mark.parametrize("call", ["copy(in);", "if (fd) return copy(in);"], ids=["direct", "conditional-return"])
def test_source_bound_caller_prerequisite_is_not_a_second_primary(accepted, settings, outcome, reverse, call):
    boundary, primary, context, package = prerequisite_fixture(
        accepted, settings, caller=CALLER.replace("copy(in);", call))
    refs = [primary["reference"], context["reference"]]
    if reverse:
        refs.reverse()
    relation = "supporting" if outcome == "satisfied" else "contradictory"
    proposal = proposal_for(package, primary["reference"], outcome, **{relation: refs})
    [result] = assessment.accept_obligations(package, proposal, boundary.resolver)
    assert result["outcome"] == outcome and not result["gaps"]
    checks = {item["reference"]["source_identity"]: item for item in result["citation_checks"]}
    assert checks[primary["reference"]["source_identity"]]["subject_binding"]
    prerequisite = checks[context["reference"]["source_identity"]]
    assert not prerequisite["subject_binding"]
    assert prerequisite["prerequisite_binding"]["kind"] == "caller"
    assert prerequisite["prerequisite_binding"]["primary"] == primary["reference"]
    assert "analyst_assessed" in prerequisite["predicate_support"]


def test_admitted_expansion_callee_can_supply_prerequisite_context(accepted, settings):
    rule = next(rule for rule in PROCEDURES if rule.control == "V1.3.3")
    boundary, primary, context, _ = prerequisite_fixture(accepted, settings)
    package = assessment_package(context, rule)
    # The source was omitted from the initial request, but remains explicitly admitted for bounded expansion.
    package["expansion_identities"].append(primary["reference"]["source_identity"])
    refs = [context["reference"], primary["reference"]]
    [result] = assessment.accept_obligations(package,
        proposal_for(package, context["reference"], "not_satisfied", contradictory=refs), boundary.resolver)
    assert result["outcome"] == "not_satisfied" and not result["gaps"]
    [check] = [item for item in result["citation_checks"] if not item["subject_binding"]]
    assert check["prerequisite_binding"]["kind"] == "callee"
    assert check["prerequisite_binding"]["call_line"] == 3


def project_prerequisites(boundary, primary, context, package, settings, tmp_path):
    calls = []

    def infer(request, **_):
        calls.append(request)
        row = proposal_for(package, primary["reference"], "not_satisfied",
                           contradictory=[primary["reference"], context["reference"]])
        return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "final",
                            "results": [{"row_id": package["row_id"], **row}]})

    assessed = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[package], settings=settings,
        worker_profile=PROFILE, reviewer_profile=REVIEWER, resolver=boundary.resolver, infer=infer)
    applicability = {"row_id": package["row_id"], "outcome": "applicable", "assessment_mode": "assessment",
                     "control_identity": "ASVS:5.0.0:V1.4.1", "component_id": "api", "project_id": "project",
                     "target_id": boundary.scope.target_snapshot, "standard": "ASVS", "version": "5.0.0",
                     "profile": "L2", "evidence": [], "gaps": []}
    joined = deterministic_join([applicability], assessed["results"])
    [row] = joined["results"]
    assert [request.role for request in calls] == ["control_assessor", "independent_reviewer"]
    assert not calls[1].transcript and "worker" not in calls[1].task_input
    projection = extract_verified_control_gaps(boundary.scope.run_id, "assessment", [row],
                                               resolver=boundary.resolver)
    return row, projection


def test_prerequisite_custody_survives_blinded_review_join_and_gap_projection(accepted, settings, tmp_path):
    boundary, primary, context, package = prerequisite_fixture(accepted, settings)
    row, projection = project_prerequisites(boundary, primary, context, package, settings, tmp_path)
    assert row["control_status"] == "not_satisfied" and row["verification_status"] == "independently_assessed"
    assert projection["verified_gaps_indexed"] == 1 and not projection["coverage_gaps"]
    assert {span["path"] for span in projection["control_gaps"][0]["subject_spans"]} == {"copy.c", "caller.c"}
    assert {ref["source_identity"] for ref in row["evidence_used"]} == {
        primary["reference"]["source_identity"], context["reference"]["source_identity"]}


@pytest.mark.parametrize("call", [
    "object.copy(in)", "object. copy(in)", "object-> copy(in)", "other:: copy(in)",
    "object./* separator */copy(in)", "object->/* separator */copy(in)",
    "other::/* separator */copy(in)", "object.\n copy(in)",
], ids=["member", "member-space", "pointer-space", "qualified-space",
        "member-comment", "pointer-comment", "qualified-comment", "member-newline"])
def test_member_and_qualified_calls_never_project_a_free_function_gap(accepted, settings, tmp_path, call):
    boundary, primary, context, package = prerequisite_fixture(
        accepted, settings, caller=CALLER.replace("copy(in)", call))
    row, projection = project_prerequisites(boundary, primary, context, package, settings, tmp_path)
    assert row["control_status"] == "cannot_verify" and row["gaps"]
    assert projection["verified_gaps_indexed"] == 0 and not projection["control_gaps"]
    checks = row["obligations"][0]["citation_checks"]
    assert not any(check.get("prerequisite_binding") for check in checks)


@pytest.mark.parametrize("call", ["/* separator */copy(in)", "return /* separator */copy(in)"],
                         ids=["statement", "return"])
def test_comments_before_free_calls_preserve_valid_projection(accepted, settings, tmp_path, call):
    boundary, primary, context, package = prerequisite_fixture(
        accepted, settings, caller=CALLER.replace("copy(in)", call))
    row, projection = project_prerequisites(boundary, primary, context, package, settings, tmp_path)
    assert row["control_status"] == "not_satisfied" and row["verification_status"] == "independently_assessed"
    assert projection["verified_gaps_indexed"] == 1 and not projection["coverage_gaps"]


def test_inline_qualified_subject_cannot_bind_a_separate_free_function_caller(accepted, settings, tmp_path):
    inline = "struct Buffer {\n" + COPY + "};\n"
    boundary = accepted({"buffer.cpp": inline, "free.cpp": COPY, "caller.cpp": CALLER},
                        languages={"buffer.cpp": "C++", "free.cpp": "C++", "caller.cpp": "C++"})
    evidence, _ = component_evidence(boundary.resolver, "api", boundary.files, settings)
    primary = next(item for item in evidence if item["reference"]["locator"]["path"] == "buffer.cpp")
    free = next(item for item in evidence if item["reference"]["locator"]["path"] == "free.cpp")
    context = next(item for item in evidence if item["reference"]["locator"]["path"] == "caller.cpp")
    assert primary["source_subject"]["name"] == "Buffer::copy"
    assert free["source_subject"]["name"] == "copy"
    assert boundary.resolver.resolve(primary["reference"], component_id="api")["source_subject"][
        "name"] == "Buffer::copy"
    package = assessment_package(primary, RULE)
    package["evidence_references"].extend((free, context))
    package["expansion_identities"].extend(
        item["reference"]["source_identity"] for item in (free, context))
    row, projection = project_prerequisites(boundary, primary, context, package, settings, tmp_path)
    assert row["control_status"] == "cannot_verify" and row["gaps"]
    assert projection["verified_gaps_indexed"] == 0 and not projection["control_gaps"]
    assert not any(check.get("prerequisite_binding") for check in row["obligations"][0]["citation_checks"])


@pytest.mark.parametrize("fault", ["unrelated", "not-admitted", "foreign", "unresolved", "no-primary",
                                  "changed-bytes", "comment-only", "build", "incomplete-primary",
                                  "incomplete-not-admitted", "redacted", "member-call", "indirect-call",
                                  "prototype-only", "assumption", "static-linkage"])
def test_prerequisite_cannot_authorize_unrelated_or_unresolved_evidence(accepted, settings, fault):
    caller = CALLER.replace(" copy(in);", " /* copy(in); */") if fault == "comment-only" else (
        CALLER.replace(" copy(in);", " other(in);") if fault == "unrelated" else CALLER)
    if fault == "member-call":
        caller = CALLER.replace("copy(in)", "object.copy(in)")
    elif fault == "indirect-call":
        caller = CALLER.replace("int fd)", "int fd, void (*copy)(char*))")
    elif fault == "prototype-only":
        caller = CALLER.replace("copy(in)", "void copy(char *)")
    elif fault == "redacted":
        caller = CALLER.replace(" copy(in);", ' char *password = "value"; copy(in);')
    boundary, primary, context, package = prerequisite_fixture(
        accepted, settings, caller=caller, primary_source="static " + COPY if fault == "static-linkage" else COPY)
    ref = deepcopy(context["reference"])
    if fault in {"not-admitted", "incomplete-not-admitted"}:
        package["evidence_references"] = [primary]
        package["expansion_identities"] = [primary["reference"]["source_identity"]]
    if fault == "foreign":
        ref["target_snapshot"] = "foreign"
    elif fault == "unresolved":
        ref["source_identity"] = "asr:source_file:missing"
    elif fault == "changed-bytes":
        boundary.data["caller.c"] += b"\n"
    elif fault == "build":
        ref["build_unit_id"] = "foreign"
    elif fault == "incomplete-primary":
        ref = boundary.resolver.materialize(boundary.files[0].identity, component_id="api",
            locator={**primary["reference"]["locator"], "lines": [1, 2]})["reference"]
    elif fault == "incomplete-not-admitted":
        ref = boundary.resolver.materialize(boundary.files[1].identity, component_id="api",
            locator={**ref["locator"], "lines": [2, 3]})["reference"]
    refs = [ref] if fault in {"no-primary", "incomplete-primary"} else [primary["reference"], ref]
    proposal = proposal_for(package, primary["reference"], "not_satisfied", contradictory=refs)
    if fault == "assumption":
        proposal["obligations"][0]["assumptions"] = ["The caller selects this symbol at runtime."]
    [result] = assessment.accept_obligations(package, proposal, boundary.resolver)
    assert result["outcome"] == "cannot_verify" and result["gaps"]
    assert not result["hypotheses"]


def test_verified_violation_obligation_indexes_control_gap_despite_unresolved_sibling(accepted, settings, tmp_path):
    sink1 = "void copy_indirect(char *s) {\n  char b[8]; strcpy(b, s);\n}\n"
    sink2 = "void copy_direct(char *s) {\n  char b[8]; strcpy(b, s);\n}\n"
    direct_caller = "void handle_request(int fd) {\n  char in[32]; recv(fd, in, sizeof(in), 0);\n  copy_direct(in);\n}\n"
    indirect_caller = "void serve_once(int fd) {\n  handle_request(fd);\n}\n"
    boundary = accepted(
        {"sink1.c": sink1, "sink2.c": sink2, "handler.c": direct_caller, "server.c": indirect_caller},
        languages={"sink1.c": "C", "sink2.c": "C", "handler.c": "C", "server.c": "C"},
    )
    ev_items, _ = component_evidence(boundary.resolver, "api", boundary.files, settings)
    by_path = {item["reference"]["locator"]["path"]: item for item in ev_items}
    sink1_ev, sink2_ev = by_path["sink1.c"], by_path["sink2.c"]
    files_by_path = {item.path: item for item in boundary.files}
    handler_ev = boundary.resolver.materialize(files_by_path["handler.c"].identity, component_id="api")
    server_ev = boundary.resolver.materialize(files_by_path["server.c"].identity, component_id="api")

    package = assessment_package(sink1_ev, RULE, row_id="row-v16-4-1")
    pkg2 = assessment_package(sink2_ev, RULE, row_id="row-v16-4-1")
    obl0 = {**deepcopy(package["proof_obligations"][0]), "obligation_id": "row-v16-4-1:obl-0"}
    obl1 = {**deepcopy(pkg2["proof_obligations"][0]), "obligation_id": "row-v16-4-1:obl-1"}
    package["proof_obligations"] = [obl0, obl1]
    package["evidence_references"] = [sink1_ev, sink2_ev, handler_ev, server_ev]
    package["expansion_identities"] = [
        item["reference"]["source_identity"] for item in (sink1_ev, sink2_ev, handler_ev, server_ev)
    ]

    def make_turn(second_outcome: str):
        o0 = proposal_for({**package, "proof_obligations": [obl0]}, sink1_ev["reference"], "not_satisfied",
                          contradictory=[sink1_ev["reference"], server_ev["reference"]])["obligations"][0]
        if second_outcome == "not_satisfied":
            o1 = proposal_for({**package, "proof_obligations": [obl1]}, sink2_ev["reference"], "not_satisfied",
                              contradictory=[sink2_ev["reference"], handler_ev["reference"]])["obligations"][0]
        else:
            o1 = {
                "obligation_id": obl1["obligation_id"],
                "subject_id": obl1["subject_id"],
                "outcome": "cannot_verify",
                "rationale": "Reviewer could not verify.",
                "supporting": [],
                "contradictory": [],
                "assumptions": [],
                "evidence_requests": ["Need runtime trace."],
                "hypotheses": [],
                "limitations": [],
            }
        return {"schema": assessment.TURN_SCHEMA, "action": "final",
                "results": [{"row_id": package["row_id"], "obligations": [o0, o1]}]}

    assessed = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path / "confirmed", batch=BATCH, packages=[package],
        settings=settings, worker_profile=PROFILE, reviewer_profile=REVIEWER, resolver=boundary.resolver,
        infer=lambda request, **_: ModelResult(make_turn("not_satisfied")))
    applicability = {
        "row_id": package["row_id"], "outcome": "applicable", "assessment_mode": "assessment",
        "control_identity": "ASVS:5.0.0:V1.4.1", "component_id": "api", "project_id": "asr:project:1",
        "target_id": boundary.scope.target_snapshot, "standard": "ASVS", "version": "5.0.0",
        "profile": "L2", "evidence": [], "gaps": [],
    }
    [joined_row] = deterministic_join([applicability], assessed["results"])["results"]
    assert [o["disposition"] for o in joined_row["obligations"]] == ["unresolved", "independently_assessed"]
    assert joined_row["control_status"] == "not_satisfied"
    assert joined_row["verification_status"] == "independently_assessed"
    projection = extract_verified_control_gaps(
        boundary.scope.run_id, "assessment", [joined_row], resolver=boundary.resolver)
    assert projection["verified_gaps_indexed"] == 1

    dissent_assessed = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path / "dissent", batch=BATCH, packages=[package],
        settings=settings, worker_profile=PROFILE, reviewer_profile=REVIEWER, resolver=boundary.resolver,
        infer=lambda request, **_: ModelResult(
            make_turn("not_satisfied" if request.role == "control_assessor" else "cannot_verify")))
    [dissent_row] = deterministic_join([applicability], dissent_assessed["results"])["results"]
    assert dissent_row["verification_status"] == "unresolved"
    dissent_proj = extract_verified_control_gaps(
        boundary.scope.run_id, "assessment", [dissent_row], resolver=boundary.resolver)
    assert dissent_proj["verified_gaps_indexed"] == 0


def test_accepted_inputs_aggregates_repeated_ownership_limitations_and_resolves_project_entity(
    accepted, settings, monkeypatch
):
    from appsec_review.owasp_workbench import evidence as ev_mod

    ambiguous_tag_rows = [
        {
            "identity": f"asr:tag_assignment:ambig-{i}",
            "kind": "tag_assignment",
            "index": "tags",
            "shard_id": "default",
            "payload": {"tag": "entry:http", "component_ownership": "ambiguous"},
            "location": None,
        }
        for i in range(25)
    ]
    ambiguous_obs_rows = [
        {
            "identity": f"asr:tool_observation:ambig-{i}",
            "kind": "tool_observation",
            "index": "analysis",
            "shard_id": "default",
            "payload": {"component_ownership": "ambiguous"},
            "location": None,
        }
        for i in range(15)
    ]
    project_row = {
        "identity": "asr:project:deadbeef",
        "kind": "project",
        "index": "components",
        "shard_id": "default",
        "payload": {"name": "smoke-cpp"},
        "location": None,
    }
    extra_shards = ({"name": "tags", "shard_id": "default", "sha256": "4" * 64, "producer": {"job": "job_security_tagging"}},)
    boundary = accepted(
        {"src/app.py": SQL},
        extra_rows=[project_row, *ambiguous_tag_rows, *ambiguous_obs_rows],
        extra_shards=extra_shards,
    )
    monkeypatch.setattr(ev_mod, "accept_manifest", lambda *args, **kwargs: boundary.scope)
    monkeypatch.setattr(ev_mod, "EvidenceResolver", lambda *args, **kwargs: boundary.resolver)
    inputs = ev_mod.accepted_inputs(
        boundary.resolver.core, settings, manifest_path=Path("data/indices/manifests/accepted.json")
    )
    comp, = inputs["components"]
    assert comp["project_id"] == "asr:project:deadbeef"
    assert "accepted routing record has ambiguous or conflicting ownership (25 records)" in inputs["limitations"]
    assert "api: accepted index record has ambiguous or conflicting ownership; 15 records omitted" in comp["limitations"]


def test_investigate_timeout_retry_and_multiturn_avoid_false_execution_deadline(accepted, settings, tmp_path, monkeypatch):
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = assessment_package(evidence)
    now = [0.0]
    monkeypatch.setattr(
        assessment,
        "Execution",
        partial(assessment.Execution, clock=lambda: now[0], sleep=lambda seconds: now.__setitem__(0, now[0] + seconds)),
    )

    retry_timeouts: list[int] = []

    def retry_infer(request, *, timeout_seconds):
        retry_timeouts.append(timeout_seconds)
        if len(retry_timeouts) == 1:
            now[0] += 5.05
            raise TimeoutError("single call timed out")
        now[0] += 2.0
        return ModelResult(unknown_turn(request))

    retried = assessment.investigate(
        repository_root=ROOT, run_root=tmp_path / "retry", batch=BATCH, packages=[package],
        role="control_assessor", profile=PROFILE, settings=settings, resolver=boundary.resolver, infer=retry_infer,
    )
    assert retried["status"] == "succeeded"
    assert retry_timeouts == [PROFILE["timeout_seconds"], PROFILE["timeout_seconds"]]
    assert [item["outcome"] for item in retried["attempts"]] == ["timeout", "succeeded"]
    assert [item["retry"] for item in retried["attempts"]] == [0, 1]

    now[0] = 0.0
    multiturn_timeouts: list[int] = []

    def multiturn_infer(request, *, timeout_seconds):
        multiturn_timeouts.append(timeout_seconds)
        now[0] += 4.0
        if not request.transcript:
            return ModelResult({
                "schema": assessment.TURN_SCHEMA,
                "action": "retrieve",
                "requests": [{"source_identity": evidence["reference"]["source_identity"], "locator": None}],
            })
        return ModelResult(unknown_turn(request))

    multiturn = assessment.investigate(
        repository_root=ROOT, run_root=tmp_path / "multiturn", batch=BATCH, packages=[package],
        role="control_assessor", profile=PROFILE, settings=settings, resolver=boundary.resolver, infer=multiturn_infer,
    )
    assert multiturn["status"] == "succeeded" and multiturn["proposal"] is not None
    assert multiturn["retrieval_requests"] == 1
    assert multiturn_timeouts == [PROFILE["timeout_seconds"], PROFILE["timeout_seconds"]]

    now[0] = 0.0
    exhausted_timeouts: list[int] = []

    def exhausted_infer(request, *, timeout_seconds):
        exhausted_timeouts.append(timeout_seconds)
        now[0] += 40.05
        raise TimeoutError("exceeded full execution budget")

    exhausted = assessment.investigate(
        repository_root=ROOT, run_root=tmp_path / "exhausted", batch=BATCH, packages=[package],
        role="control_assessor", profile=PROFILE, settings=settings, resolver=boundary.resolver, infer=exhausted_infer,
    )
    assert exhausted["status"] == "execution_deadline" and exhausted["proposal"] is None
    assert exhausted_timeouts == [PROFILE["timeout_seconds"]]


def test_run_batch_skips_independent_reviewer_when_worker_proposal_is_none(accepted, settings, tmp_path):
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = assessment_package(evidence)
    roles_seen: list[str] = []

    def failing_worker_infer(request, *, timeout_seconds):
        roles_seen.append(request.role)
        if request.role == "control_assessor":
            raise TimeoutError("worker timed out")
        return ModelResult(unknown_turn(request))

    direct = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path / "direct", batch=BATCH, packages=[package],
        settings=settings, worker_profile=PROFILE, reviewer_profile=REVIEWER, fallback_profile=PROFILE,
        resolver=boundary.resolver, infer=failing_worker_infer, independent=True,
    )
    assert roles_seen == ["control_assessor", "control_assessor"]
    assert direct["independent_review"] == {"status": "not_dispatched", "proposal": None, "attempts": []}
    [direct_row] = direct["results"]
    assert direct_row["status"] == "cannot_verify"
    assert direct_row["verification_status"] == "pending"
    assert direct_row["reviewer_attempt_count"] == 0
    assert "worker: timeout" in direct_row["gaps"] and "reviewer: not_dispatched" in direct_row["gaps"]

    deadline_worker = {
        **direct["worker"],
        "status": "execution_deadline",
        "proposal": None,
        "row_status": {package["row_id"]: "execution_deadline"},
        "row_gaps": {package["row_id"]: ["ExecutionLimit: execution_deadline"]},
    }
    reverified_calls: list[str] = []
    reverified = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path / "reverify", batch=BATCH, packages=[package],
        settings=settings, worker_profile=PROFILE, reviewer_profile=REVIEWER,
        resolver=boundary.resolver,
        infer=lambda request, **_: (reverified_calls.append(request.role), ModelResult(unknown_turn(request)))[1],
        independent=True, worker_result=deadline_worker,
    )
    assert not reverified_calls
    assert reverified["independent_review"] == {"status": "not_dispatched", "proposal": None, "attempts": []}
    [reverified_row] = reverified["results"]
    assert reverified_row["status"] == "cannot_verify"
    assert reverified_row["execution_completion"] == "execution_deadline"
    assert reverified_row["verification_status"] == "pending"
    assert reverified_row["reviewer_attempt_count"] == 0
    assert "worker: execution_deadline" in reverified_row["gaps"]

    present_roles: list[str] = []

    def succeeding_infer(request, *, timeout_seconds):
        present_roles.append(request.role)
        return ModelResult({
            "schema": assessment.TURN_SCHEMA,
            "action": "final",
            "results": [{"row_id": package["row_id"], **proposal_for(package, evidence["reference"], "not_satisfied")}],
        })

    worker_ok = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path / "ok", batch=BATCH, packages=[package],
        settings=settings, worker_profile=PROFILE, reviewer_profile=REVIEWER,
        resolver=boundary.resolver, infer=succeeding_infer, independent=False,
    )
    assert present_roles == ["control_assessor"]
    verified_ok = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path / "ok", batch=BATCH, packages=[package],
        settings=settings, worker_profile=PROFILE, reviewer_profile=REVIEWER,
        resolver=boundary.resolver, infer=succeeding_infer, independent=True,
        worker_result=worker_ok["worker"],
    )
    assert present_roles == ["control_assessor", "independent_reviewer"]
    assert verified_ok["independent_review"]["status"] == "succeeded"
    assert verified_ok["results"][0]["verification_status"] == "independently_assessed"



def test_incomplete_auxiliary_citation_does_not_poison_complete_primary_obligation(accepted, settings, tmp_path):
    multi_fn = (
        "#include <string.h>\n\n"
        + COPY
        + "\nvoid helper_top(char *s) {\n  if (!s) return;\n}\n"
    )
    boundary, primary, context, package = prerequisite_fixture(accepted, settings, primary_source=multi_fn)
    incomplete_caller = boundary.resolver.materialize(
        boundary.files[1].identity, component_id="api",
        locator={**context["reference"]["locator"], "lines": [2, 3]},
    )["reference"]

    def infer(request, *, timeout_seconds):
        if request.role == "control_assessor":
            refs = [primary["reference"], incomplete_caller]
        else:
            refs = [primary["reference"]]
        return ModelResult({
            "schema": assessment.TURN_SCHEMA,
            "action": "final",
            "results": [{"row_id": package["row_id"], **proposal_for(package, primary["reference"], "not_satisfied", contradictory=refs)}],
        })

    batch = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path / "adverse", batch=BATCH, packages=[package],
        settings=settings, worker_profile=PROFILE, reviewer_profile=REVIEWER,
        resolver=boundary.resolver, infer=infer,
    )
    [verified_row] = batch["results"]
    assert verified_row["status"] == "not_satisfied"
    assert verified_row["verification_status"] == "independently_assessed"
    assert not verified_row["disagreements"]
    obl = verified_row["obligations"][0]
    assert obl["obligation"]["obligation_id"] == package["proof_obligations"][0]["obligation_id"]
    assert obl["outcome"] == "not_satisfied" and obl["final_outcome"] == "not_satisfied"
    assert obl["disposition"] == "independently_assessed"
    assert obl["contradictory"] == [primary["reference"]]
    assert not obl["gaps"]
    assert any("incomplete, redacted or ambiguous evidence" in lim for lim in obl["limitations"])
    assert obl["citation_checks"][0]["subject_binding"] is True and obl["citation_checks"][0].get("reason") is None
    assert obl["citation_checks"][1]["resolution"] == "resolved"
    assert obl["citation_checks"][1]["predicate_support"] == "unestablished"
    assert "incomplete, redacted or ambiguous evidence" in obl["citation_checks"][1]["reason"]

    applicability = {"row_id": package["row_id"], "outcome": "applicable", "assessment_mode": "assessment",
                     "control_identity": "ASVS:5.0.0:V1.4.1", "component_id": "api", "project_id": "project",
                     "target_id": boundary.scope.target_snapshot, "standard": "ASVS", "version": "5.0.0",
                     "profile": "L2", "evidence": [], "gaps": []}
    joined = deterministic_join([applicability], batch["results"])
    [joined_row] = joined["results"]
    assert joined_row["control_status"] == "not_satisfied" and joined_row["verification_status"] == "independently_assessed"
    projection = extract_verified_control_gaps(boundary.scope.run_id, "assessment", [joined_row],
                                               resolver=boundary.resolver)
    assert projection["verified_gaps_indexed"] == 1
    [gap_record] = projection["control_gaps"]
    assert [span["path"] for span in gap_record["subject_spans"]] == ["copy.c"]

    multi_span = boundary.resolver.materialize(
        boundary.files[0].identity, component_id="api",
        locator={**primary["reference"]["locator"], "lines": [1, 9]},
    )["reference"]
    satisfied_prop = proposal_for(
        package, primary["reference"], "satisfied",
        supporting=[primary["reference"], multi_span, context["reference"]],
    )
    sat_obl = assessment.accept_obligations(package, satisfied_prop, boundary.resolver)[0]
    assert sat_obl["outcome"] == "satisfied" and not sat_obl["gaps"]
    assert sat_obl["supporting"] == [primary["reference"], context["reference"]]
    assert any("incomplete, redacted or ambiguous evidence" in lim for lim in sat_obl["limitations"])

    contradicted_sat = proposal_for(
        package, primary["reference"], "satisfied",
        supporting=[primary["reference"]], contradictory=[incomplete_caller],
    )
    contra_obl = assessment.accept_obligations(package, contradicted_sat, boundary.resolver)[0]
    assert contra_obl["outcome"] == "cannot_verify" and contra_obl["gaps"]


@pytest.mark.parametrize("burst_size", [9, 12])
def test_twelve_query_retrieve_burst_succeeds_and_contract_discloses_turn_bound(
    accepted, settings, tmp_path, burst_size,
):
    from dataclasses import replace

    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = assessment_package(evidence)
    settings_12 = replace(settings, max_queries=12, max_turns=4)
    max_requests = assessment._max_requests_per_turn(settings_12)
    assert max_requests == 24

    with pytest.raises(ValueError, match='not nested under "retrieve"'):
        assessment._validate_retrieval(
            {"schema": assessment.TURN_SCHEMA, "action": "retrieve", "retrieve": {"requests": []}},
            max_requests=max_requests,
        )
    with pytest.raises(ValueError, match="1..24 items, got 0"):
        assessment._validate_retrieval(
            {"schema": assessment.TURN_SCHEMA, "action": "retrieve", "requests": []},
            max_requests=max_requests,
        )
    with pytest.raises(ValueError, match="length 25 exceeds per-turn limit 24"):
        assessment._validate_retrieval(
            {
                "schema": assessment.TURN_SCHEMA,
                "action": "retrieve",
                "requests": [{"source_identity": evidence["reference"]["source_identity"], "locator": None}] * 25,
            },
            max_requests=max_requests,
        )

    calls = []

    def infer(request, *, timeout_seconds):
        calls.append(request)
        if not request.transcript:
            return ModelResult({
                "schema": assessment.TURN_SCHEMA,
                "action": "retrieve",
                "requests": [
                    {"source_identity": evidence["reference"]["source_identity"], "locator": None}
                ] * burst_size,
            })
        return ModelResult(unknown_turn(request))

    result = assessment.investigate(
        repository_root=ROOT, run_root=tmp_path / f"burst-{burst_size}", batch=BATCH, packages=[package],
        role="control_assessor", profile=PROFILE, settings=settings_12, resolver=boundary.resolver, infer=infer,
    )
    assert result["status"] == "succeeded" and len(calls) == 2
    assert result["retrieval_requests"] == burst_size
    assert calls[0].task_input["capability_limits"]["max_requests_per_turn"] == 24
    assert calls[0].capability_artifact_card["limits"]["max_requests_per_turn"] == 24
    contract = calls[0].task_input["contract"]
    assert contract["max_requests_per_turn"] == 24
    assert set(contract["retrieve"]) == {"schema", "action", "requests"}
    assert contract["retrieve"]["schema"] == assessment.TURN_SCHEMA
    assert contract["retrieve"]["action"] == "retrieve"
    assert set(contract["final"]) == {"schema", "action", "results"}
    assert contract["final"]["schema"] == assessment.TURN_SCHEMA
    assert contract["final"]["action"] == "final"


def test_malformed_turn_propagates_repair_errors_across_retries_and_resets_next_turn(
    accepted, settings, tmp_path,
):
    from dataclasses import replace
    from appsec_review.owasp_workbench.batching import estimate_tokens

    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = assessment_package(evidence)
    package["graph_context"] = [
        {"identity": f"graph:{idx}", "tag": "call", "payload": {"text": "g" * 300}}
        for idx in range(6)
    ]
    settings_12 = replace(settings, max_queries=12, max_turns=4)
    profile_retries = {**PROFILE, "retries": 2}
    calls = []

    def infer(request, *, timeout_seconds):
        calls.append(request)
        if len(calls) == 1:
            return ModelResult({
                "schema": assessment.TURN_SCHEMA,
                "action": "retrieve",
                "retrieve": {"requests": [{"source_identity": evidence["reference"]["source_identity"], "locator": None}]},
            })
        if len(calls) == 2:
            return ModelResult({
                "schema": assessment.TURN_SCHEMA,
                "action": "retrieve",
                "requests": [{"source_identity": evidence["reference"]["source_identity"], "locator": None}] * 25,
            })
        if len(calls) == 3:
            return ModelResult({
                "schema": assessment.TURN_SCHEMA,
                "action": "retrieve",
                "requests": [{"source_identity": evidence["reference"]["source_identity"], "locator": None}],
            })
        return ModelResult(unknown_turn(request))

    result = assessment.investigate(
        repository_root=ROOT, run_root=tmp_path / "repair-prop", batch=BATCH, packages=[package],
        role="control_assessor", profile=profile_retries, settings=settings_12,
        resolver=boundary.resolver, infer=infer,
    )
    assert result["status"] == "succeeded" and len(calls) == 4
    assert calls[0].repair_errors == ()
    assert len(calls[1].repair_errors) == 1
    assert 'not nested under "retrieve"' in calls[1].repair_errors[0]
    assert len(calls[2].repair_errors) == 2
    assert "exceeds per-turn limit 24" in calls[2].repair_errors[1]
    assert calls[3].repair_errors == ()
    assert len(calls[3].transcript) == 2

    # Also verify retry token estimation accounts for repair_errors and trims context when tight.
    turn0_tokens = estimate_tokens(calls[0])
    tight_budget = turn0_tokens + 5
    tight_calls = []

    def tight_infer(request, *, timeout_seconds):
        tight_calls.append(request)
        assert estimate_tokens(request) <= tight_budget
        if len(tight_calls) == 1:
            return ModelResult({
                "schema": assessment.TURN_SCHEMA,
                "action": "retrieve",
                "retrieve": {"requests": []},
            })
        return ModelResult(unknown_turn(request))

    tight_result = assessment.investigate(
        repository_root=ROOT, run_root=tmp_path / "repair-budget", batch=BATCH, packages=[package],
        role="control_assessor", profile={**profile_retries, "max_input_tokens": tight_budget},
        settings=settings_12, resolver=boundary.resolver, infer=tight_infer,
    )
    assert tight_result["status"] == "succeeded" and len(tight_calls) == 2
    assert "trimmed" not in tight_calls[0].task_input
    assert tight_calls[1].repair_errors
    assert tight_calls[1].task_input.get("trimmed") is not None


def test_tunable_min_and_max_requests_per_turn_and_deadlock_safe_clamping(
    accepted, settings, tmp_path,
):
    from dataclasses import replace

    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = assessment_package(evidence)
    tuned = replace(
        settings,
        min_requests_per_turn=3,
        max_requests_per_turn=25,
        max_queries=4,
        max_turns=4,
        max_assessor_rounds=4,
        max_text_chars=512,
        max_list_items=6,
        max_citations=5,
        max_hypotheses=2,
    )
    assert assessment._min_requests_per_turn(tuned) == 3
    assert assessment._max_requests_per_turn(tuned) == 25

    calls = []

    def infer(request, *, timeout_seconds):
        calls.append(request)
        req_item = {"source_identity": evidence["reference"]["source_identity"], "locator": None}
        if len(calls) == 1:
            return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "retrieve", "requests": [req_item] * 2})
        if len(calls) == 2:
            return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "retrieve", "requests": [req_item] * 3})
        if len(calls) == 3:
            # Only 1 query remains (< min_requests_per_turn=3); effective_min must clamp to 1.
            return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "retrieve", "requests": [req_item]})
        return ModelResult(unknown_turn(request))

    result = assessment.investigate(
        repository_root=ROOT,
        run_root=tmp_path / "tunable-turn-bounds",
        batch=BATCH,
        packages=[package],
        role="control_assessor",
        profile={**PROFILE, "retries": 2},
        settings=tuned,
        resolver=boundary.resolver,
        infer=infer,
    )
    assert result["status"] == "succeeded" and len(calls) == 4
    assert result["retrieval_requests"] == 4
    assert "3..25 items, got 2" in calls[1].repair_errors[0]
    limits = calls[0].task_input["capability_limits"]
    assert limits["min_requests_per_turn"] == 3
    assert limits["max_requests_per_turn"] == 25
    assert limits["max_text_chars"] == 512
    assert limits["max_list_items"] == 6
    assert limits["max_citations"] == 5
    assert limits["max_hypotheses"] == 2
    card = calls[0].capability_artifact_card
    assert card["limits"]["min_requests_per_turn"] == 3
    assert card["limits"]["max_requests_per_turn"] == 25
    assert card["limits"]["max_text_chars"] == 512
    assert calls[2].capability_artifact_card["remaining"]["min_requests_this_turn"] == 1
    assert calls[2].capability_artifact_card["remaining"]["max_requests_this_turn"] == 1


def test_tunable_final_turn_bounds_and_batch_split_tunables(accepted, settings):
    from dataclasses import replace
    from appsec_review.config import load_config
    from appsec_review.jobs.job_owasp_control_assessment.job import _effective_max_batch_size

    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = assessment_package(evidence)
    tight = replace(
        settings,
        max_text_chars=128,
        max_list_items=2,
        max_citations=1,
        max_hypotheses=1,
    )
    valid_row = {"row_id": package["row_id"], **proposal_for(package, evidence["reference"], "not_satisfied")}

    over_text = deepcopy(valid_row)
    over_text["obligations"][0]["rationale"] = "x" * 129
    with pytest.raises(ValueError, match="bounded nonempty string"):
        assessment.validate_final({"schema": assessment.TURN_SCHEMA, "action": "final", "results": [over_text]}, [package], settings=tight)

    over_list = deepcopy(valid_row)
    over_list["obligations"][0]["limitations"] = ["a", "b", "c"]
    with pytest.raises(ValueError, match="bounded string array"):
        assessment.validate_final({"schema": assessment.TURN_SCHEMA, "action": "final", "results": [over_list]}, [package], settings=tight)

    over_cite = deepcopy(valid_row)
    over_cite["obligations"][0]["contradictory"] = [evidence["reference"], evidence["reference"]]
    with pytest.raises(ValueError, match="bounded typed reference arrays"):
        assessment.validate_final({"schema": assessment.TURN_SCHEMA, "action": "final", "results": [over_cite]}, [package], settings=tight)

    raw_base = deepcopy(dict(load_config(ROOT / "appsec-review.toml").job("job_owasp_control_assessment").settings))
    raw_base["max_batch_size"] = 12
    raw_base["max_subjects_per_control"] = 8
    raw_base["max_obligations_per_batch"] = 96
    raw_base["high_reasoning_tokens_per_subject"] = 2000
    raw_base["standard_tokens_per_subject"] = 500
    raw_base["model"] = {**raw_base["model"], "reasoning": "high", "max_output_tokens": 16000}
    raw_base["models"] = {
        **raw_base["models"],
        raw_base["reviewer_profile"]: {
            **raw_base["models"][raw_base["reviewer_profile"]],
            "reasoning": "high",
            "max_output_tokens": 16000,
        },
    }
    assert _effective_max_batch_size(raw_base) == 1  # 16000 // (8 * 2000) == 1

    std_raw = deepcopy(raw_base)
    std_raw["model"]["reasoning"] = "medium"
    std_raw["models"][std_raw["reviewer_profile"]]["reasoning"] = "medium"
    assert _effective_max_batch_size(std_raw) == 4   # 16000 // (8 * 500) == 4

    obl_capped = deepcopy(std_raw)
    obl_capped["max_obligations_per_batch"] = 16
    assert _effective_max_batch_size(obl_capped) == 2  # 16 // 8 == 2


def test_echoed_unsupported_coverage_obligation_is_stripped_and_validate_final_names_missing_ids(
    tmp_path, accepted, settings
) -> None:
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = deepcopy(assessment_package(evidence))
    second_ob = {**deepcopy(package["proof_obligations"][0]), "obligation_id": f"{package['row_id']}:ob-extra"}
    coverage_ob = {
        "obligation_id": f"{package['row_id']}:coverage",
        "subject_id": "api",
        "supported": False,
        "reason": "coverage is evaluated deterministically",
    }
    package["proof_obligations"] = [package["proof_obligations"][0], second_ob, coverage_ob]

    base_row = {"row_id": package["row_id"], **proposal_for(package, evidence["reference"], "not_satisfied")}
    valid_row = {
        "row_id": package["row_id"],
        "obligations": [
            base_row["obligations"][0],
            {**deepcopy(base_row["obligations"][0]), "obligation_id": second_ob["obligation_id"]},
        ],
    }
    assert len(valid_row["obligations"]) == 2

    # Omitting second_ob names exact missing obligation_id
    omitted_row = {**valid_row, "obligations": [valid_row["obligations"][0]]}
    with pytest.raises(ValueError, match=r"OWASP proposal omitted material obligations.*:ob-extra"):
        assessment.validate_final(
            {"schema": assessment.TURN_SCHEMA, "action": "final", "results": [omitted_row]},
            [package],
            settings=settings,
        )

    # Extra unknown obligation alongside all expected obligations reports duplicate/unknown, NOT omission
    bogus_item = {**deepcopy(valid_row["obligations"][0]), "obligation_id": "bogus:unknown-id"}
    extra_row = {**valid_row, "obligations": [*valid_row["obligations"], bogus_item]}
    with pytest.raises(ValueError, match=r"OWASP proposal has a duplicate, unknown or invalid obligation.*bogus:unknown-id"):
        assessment.validate_final(
            {"schema": assessment.TURN_SCHEMA, "action": "final", "results": [extra_row]},
            [package],
            settings=settings,
        )

    # Live/replay worker echoing unsupported <row_id>:coverage on final is stripped and succeeds cleanly
    coverage_echo = {**deepcopy(valid_row["obligations"][0]), "obligation_id": coverage_ob["obligation_id"]}
    calls = []

    def infer(request, *, timeout_seconds):
        calls.append(request)
        return ModelResult({
            "schema": assessment.TURN_SCHEMA,
            "action": "final",
            "results": [{**valid_row, "obligations": [*valid_row["obligations"], coverage_echo]}],
        })

    outcome = assessment.investigate(
        repository_root=ROOT,
        run_root=tmp_path / "echoed-coverage",
        batch=BATCH,
        packages=[package],
        role="control_assessor",
        profile=PROFILE,
        settings=settings,
        resolver=boundary.resolver,
        infer=infer,
    )
    assert outcome["status"] == "succeeded" and len(calls) == 1
    expected_map = calls[0].task_input["contract"]["expected_supported_obligations"]
    assert expected_map == {
        package["row_id"]: [package["proof_obligations"][0]["obligation_id"], second_ob["obligation_id"]]
    }
    returned_ids = [item["obligation_id"] for item in outcome["proposal"]["results"][0]["obligations"]]
    assert returned_ids == [package["proof_obligations"][0]["obligation_id"], second_ob["obligation_id"]]
