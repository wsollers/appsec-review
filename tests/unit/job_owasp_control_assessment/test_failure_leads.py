"""Every function that fails a control is a lead of its own, with its own place, evidence and reachability."""
from __future__ import annotations

from copy import deepcopy
import json

import jsonschema
import pytest

from appsec_review.indexing import products
from appsec_review.jobs.job_review_data_indexing.job import owasp_status
from appsec_review.owasp_workbench.engine import AGREED_ONLY, extract_verified_control_gaps
from appsec_review.owasp_workbench.evidence import EvidenceResolver
from appsec_review.owasp_workbench.failures import by_finding, split_failures
from appsec_review.retrieval import RetrievalCore
from appsec_review.review.packages import MAX_COMPACTED_CONTROL_BYTES, compact_control_assessment
from appsec_review.review.scope import accept_manifest
from appsec_review.threat_model.index_view import IndexEvidenceView
from tests.test_owasp_downstream import (
    ROOT, SCHEMA, _fixture, _publish, _record, _references, project_and_assemble,
)

HANDLER, HELPER, PARSER = "svc/api/handler.py", "svc/api/util.py", "native/src/parse.c"
NATIVE = "component:0002"


def about(record, path, lines, function, *, takes_input=False, recogniser="sql/1"):
    """Say which function the only answer of this row is about, as the real assessment does."""
    [answer] = record["obligations"]
    answer["obligation"].update(procedure={"recognizer": recogniser}, subject={
        "name": f"query in {function}", "locator": {"kind": "source", "path": path, "lines": lines},
        "source_subject": {"name": function, "language": "c-cpp", "entries": ["request"] if takes_input else []}})
    return record


def failure(fixture, path, lines, function, *, row_id="owasp:sql", component=None, **options):
    references = _references(fixture, *((component,) if component else ("component:0001",)), path)
    record = _record(*references, row_id=row_id, **({"component": component} if component else {}))
    return about(record, path, lines, function, **options)


def one_row(first, *others):
    """The same control and component: one row with every answer."""
    row = deepcopy(first)
    for number, other in enumerate(others):
        other = json.loads(json.dumps(other).replace(f"{first['row_id']}:", f"{first['row_id']}:{number}:"))
        for name in ("obligations", "observations", "disagreements"):
            row[name] += other[name]
    return row


def leads_of(result):
    return [lead for lead in result.collection.leads if lead.family == "owasp_control"]


def rows_of(result):
    return [item["payload"]["result"] for item in result.product_rows if "failure" not in item["payload"]["result"]]


def test_two_failing_functions_of_one_row_are_two_leads_with_their_own_reachability(tmp_path):
    fixture = _fixture(tmp_path)
    row = one_row(failure(fixture, HANDLER, [1, 9], "handle", takes_input=True),
                  failure(fixture, HELPER, [1, 4], "helper"))
    row["observations"][1]["mechanism"] = "the helper joins text into SQL"
    row["limitations"] = [f"limit {number} of the whole component" for number in range(300)]
    _publish(fixture, [row])
    result = project_and_assemble(fixture)
    leads = {lead.path: lead for lead in leads_of(result)}
    assert set(leads) == {HANDLER, HELPER}
    assert {path: (lead.start_line, lead.location_exact, lead.control_assessment["untrusted_input"],
                   lead.control_assessment["failure"]["function"]) for path, lead in leads.items()} == {
        HANDLER: (1, True, "shown", "handle"), HELPER: (1, True, "not_shown", "helper")}
    assert leads[HELPER].message == "the helper joins text into SQL"
    for lead in leads.values():
        assert len(lead.control_assessment["obligations"]) == 1
        assert len(lead.control_assessment["limitations"]) < 5
    assert {item["locator"]["path"] for item in leads[HELPER].control_assessment["evidence"]} == {HELPER}

    [summary] = rows_of(result)
    assert {(item["path"], item["untrusted_input"], item["lead"]) for item in summary["failures"]} == {
        (lead.path, lead.control_assessment["untrusted_input"], lead.observation_id) for lead in leads.values()}
    assert result.derived.counts["failed_answers"] == result.derived.counts["failure_leads"] == 2
    assert "failed_answers_merged" not in result.derived.counts

    # An index from before this change has no such list; its row is read as it always was.
    old = {name: value for name, value in summary.items() if not name.startswith("failure")}
    loaded = products.load_control_assessment(fixture.run_root, result.scope.target_snapshot, old)
    assert len(loaded["obligations"]) == 2 and "failures" not in loaded


def test_each_file_shows_only_the_failure_that_is_about_it(tmp_path):
    fixture = _fixture(tmp_path)
    passed = failure(fixture, HELPER, [1, 4], "helper")
    passed["obligations"][0].update(outcome="satisfied", final_outcome="satisfied", disposition="independently_assessed")
    passed["observations"] = []
    _publish(fixture, [one_row(failure(fixture, HANDLER, [1, 9], "handle", takes_input=True), passed)])
    result = project_and_assemble(fixture)
    told = {}
    for package in result.assembly.packages:
        jsonschema.Draft202012Validator(SCHEMA).validate(package.document())
        document = package.resolved()
        files = {path for path in (HANDLER, HELPER) if fixture.ids[path] in document["scope"].get("source_ids", ())}
        told.setdefault(frozenset(files), []).append(
            [entry["control_assessment"] for entry in document["context"] if entry["role"] == "control_context"])
    assert all([item["failure"]["function"] for item in controls] == ["handle"] for controls in told[frozenset({HANDLER})])
    for controls in told[frozenset({HANDLER, HELPER})]:
        [summary] = [item for item in controls if "failure" not in item]
        assert len(controls) == 2
        assert [item["final_outcome"] for item in summary["obligations"]] == ["satisfied"]
        assert summary["observations"] == [] and summary["failure_count"] == 1


@pytest.mark.parametrize("own", [
    lambda subject, number: subject["locator"].update(columns=[10 * number, 10 * number + 9]),
    lambda subject, number: subject.update(content_sha256=f"{number:064x}"),
], ids=["columns", "content"])
def test_two_failing_calls_on_one_line_are_two_leads(tmp_path, own):
    fixture = _fixture(tmp_path)
    calls = [failure(fixture, HANDLER, [3, 3], "handle") for _ in range(2)]
    for number, call in enumerate(calls):
        own(call["obligations"][0]["obligation"]["subject"], number)
    _publish(fixture, [one_row(*calls)])
    result = project_and_assemble(fixture)
    assert len({lead.observation_id for lead in leads_of(result)}) == 2
    assert result.derived.counts["failure_leads"] == 2 and "failed_answers_merged" not in result.derived.counts

    copies = [split_failures({**call, "component_id": component})[0]
              for call in calls for component in ("component:0001", "component:0009")]
    assert [len(found) for found in by_finding(copies)] == [2, 2]


def test_a_failure_without_usable_evidence_is_listed_without_a_lead(tmp_path):
    fixture = _fixture(tmp_path)
    unusable = failure(fixture, HELPER, [1, 4], "helper")
    unusable["observations"] = []
    _publish(fixture, [one_row(failure(fixture, HANDLER, [1, 9], "handle"), unusable)])
    result = project_and_assemble(fixture)
    [lead] = leads_of(result)  # The row is no second lead for the function that has one.
    assert lead.path == HANDLER
    [summary] = rows_of(result)
    assert {item["path"]: item["lead"] for item in summary["failures"]} == {HANDLER: lead.observation_id, HELPER: None}
    assert (summary["failures_without_lead"], summary["failures_beyond_fact_bound"]) == (1, 0)
    counts = result.derived.counts
    assert (counts["failed_answers"], counts["failure_leads"], counts["failures_without_usable_evidence"]) == (2, 1, 1)
    assert "failed_answers_merged" not in counts


def test_the_same_answer_for_two_components_is_one_lead_that_names_both(tmp_path):
    fixture = _fixture(tmp_path)
    asked = failure(fixture, PARSER, [1, 5], "parse", row_id="owasp:asked", component=NATIVE)
    copy = failure(fixture, HELPER, [1, 5], "parse", row_id="owasp:copy")
    copy["obligations"][0]["obligation"]["subject"]["locator"]["path"] = PARSER
    copy["shared_answer_count"] = 1
    copy["shared_answers"] = [{"obligation_id": "owasp:copy:binding", "asked_row_id": "owasp:asked",
                               "asked_obligation_id": "owasp:asked:binding"}]
    _publish(fixture, [asked, copy])
    result = project_and_assemble(fixture)
    [lead] = leads_of(result)
    block = lead.control_assessment["failure"]
    assert block["components"] == [NATIVE, "component:0001"]
    assert [item["row_id"] for item in block["answers"]] == ["owasp:asked", "owasp:copy"]
    assert {item["lead"] for summary in rows_of(result) for item in summary["failures"]} == {lead.observation_id}
    counts = result.derived.counts
    assert (counts["failed_answers"], counts["failure_leads"], counts["failed_answers_merged"]) == (2, 1, 1)


def test_two_controls_that_fail_on_one_function_are_two_linked_leads(tmp_path):
    fixture = _fixture(tmp_path)
    first = failure(fixture, HANDLER, [1, 9], "handle")
    second = {**failure(fixture, HANDLER, [1, 9], "handle", row_id="owasp:other"), "control_identity": "asvs:5.0.0:V2.2.1"}
    _publish(fixture, [first, second])
    leads = leads_of(project_and_assemble(fixture))
    assert len(leads) == 2
    for lead, other in (leads, reversed(leads)):
        assert lead.control_assessment["failure"]["linked"] == [
            {"lead": other.observation_id, "control_identity": other.rule_id}]


def test_a_failure_of_the_reviewer_alone_is_labelled_inside_a_failed_row(tmp_path):
    fixture = _fixture(tmp_path)
    other = failure(fixture, HELPER, [1, 4], "helper")
    [answer] = other["obligations"]
    review = answer["independent_assessment"]
    review.update(outcome="not_satisfied", contradictory=answer["contradictory"], supporting=[], rationale="no binding")
    answer.update(outcome="cannot_verify", final_outcome="cannot_verify", disposition="unresolved", contradictory=[])
    other["observations"] = other["disagreements"] = []
    _publish(fixture, [one_row(failure(fixture, HANDLER, [1, 9], "handle", takes_input=True), other)])
    leads = {lead.path: lead.control_assessment for lead in leads_of(project_and_assemble(fixture))}
    assert leads[HELPER]["dispute"]["reason"] == "reviewer_only"
    assert (leads[HELPER]["control_status"], leads[HELPER]["untrusted_input"]) == ("cannot_verify", "not_shown")
    assert "dispute" not in leads[HANDLER]


def test_failures_without_a_function_stay_one_lead(tmp_path):
    fixture = _fixture(tmp_path)
    nameless = [_record(*_references(fixture)) for _ in range(2)]
    _publish(fixture, [one_row(failure(fixture, HELPER, [1, 4], "helper"), *nameless),
                       {**one_row(*[{**item, "row_id": "owasp:sql"} for item in nameless]), "row_id": "owasp:none",
                        "control_identity": "asvs:5.0.0:V2.2.1"}])
    result = project_and_assemble(fixture)
    assert sorted((lead.rule_id[-6:], lead.path or "") for lead in leads_of(result)) == [
        ("V1.2.4", ""), ("V1.2.4", HELPER), ("V2.2.1", "")]
    counts = result.derived.counts
    assert (counts["failed_answers"], counts["failure_leads"], counts["failed_answers_merged"]) == (5, 3, 2)


def test_the_identity_of_a_failure_depends_on_its_control_place_and_question_only(tmp_path):
    fixture = _fixture(tmp_path)
    first = failure(fixture, HANDLER, [1, 9], "handle")
    again = failure(fixture, HANDLER, [1, 9], "handle", row_id="later", component="component:0001", recogniser="sql/2")
    again["obligations"][0]["rationale"] = "worded differently"
    again["component_id"] = "component:0009"
    [found] = by_finding(item for row in (first, again) for item in split_failures(row))
    assert len(found) == 2 and found[0].key == found[1].key
    for change in ({"recogniser": "log/1"}, {"function": "other"}):
        other = failure(fixture, HANDLER, [1, 9], **{"function": "handle", **change})
        assert split_failures(other)[0].key != found[0].key


@pytest.mark.parametrize("bound", [1, 2])
def test_a_failure_beyond_the_fact_bound_keeps_its_row_as_a_lead(tmp_path, bound):
    fixture = _fixture(tmp_path)
    _publish(fixture, [one_row(failure(fixture, HANDLER, [1, 9], "handle"), failure(fixture, HELPER, [1, 4], "helper"))])
    scope = accept_manifest(fixture.run_root)
    context = products.ProductContext(fixture.run_root, fixture.snapshot, scope.store, {}, {},
                                      owasp_status(fixture.run_root), bound, "test")
    derived = products.product_rule("control_evidence").build(context, ())
    assert len(derived.entities) == bound
    row = derived.entities[0].payload["result"]
    assert row["failures_without_lead"] == row["failures_beyond_fact_bound"] == 3 - bound
    assert derived.counts["failures_beyond_fact_bound"] == 3 - bound
    assert derived.counts["failed_answers"] == 2
    assert any("exceeded the fact bound" in gap for gap in derived.gaps)


def test_the_gap_list_and_the_threat_model_judge_each_function_by_itself(tmp_path):
    fixture = _fixture(tmp_path)
    row = one_row(failure(fixture, HELPER, [1, 4], "helper"), failure(fixture, HANDLER, [1, 9], "handle", takes_input=True))
    row["verification_status"] = "independently_assessed"
    for number, item in enumerate(row["obligations"]):
        item["disposition"] = "independently_assessed"
        row["observations"][number]["mechanism"] = f"mechanism {number}"
    resolver = EvidenceResolver(RetrievalCore(fixture.runs_dir, fixture.run_id), accept_manifest(fixture.run_root))
    summary = extract_verified_control_gaps(fixture.run_id, "assessment", [row], resolver=resolver)
    jsonschema.validate(summary, json.loads(
        (ROOT / "docs/schemas/owasp-workbench/owasp-control-gap.schema.json").read_text(encoding="utf-8")))
    [gap] = summary["control_gaps"]
    assert [(item["function"], item["untrusted_input"]) for item in gap["failures"]] == [
        ("helper", "not_shown"), ("handle", "shown")]
    payload = IndexEvidenceView._normalize_owasp_control_gaps_payload(summary)
    [taken] = payload["gaps"]
    assert (taken["path"], taken["mechanisms"], payload["unconfirmed_gap_count"]) == (HANDLER, ["mechanism 1"], 1)
    assert "mechanism 0" not in taken["summary"]

    _publish(fixture, [row])
    result = project_and_assemble(fixture)
    assert {lead.path: AGREED_ONLY in lead.control_assessment["limitations"] for lead in leads_of(result)} == {
        HELPER: True, HANDLER: False}
    [found] = result.core.query_owasp_gaps()["results"]  # The function with shown input, not the summary row again.
    assert found["payload"]["result"]["failure"]["function"] == "handle"


def test_a_confirmed_failure_without_a_function_keeps_its_gap_in_the_threat_model(tmp_path):
    fixture = _fixture(tmp_path)
    row = one_row(failure(fixture, HELPER, [1, 4], "helper"), _record(*_references(fixture, "component:0001", HANDLER)))
    row["verification_status"] = "independently_assessed"
    for number, item in enumerate(row["obligations"]):
        item["disposition"] = "independently_assessed"
        row["observations"][number]["mechanism"] = f"mechanism {number}"
    resolver = EvidenceResolver(RetrievalCore(fixture.runs_dir, fixture.run_id), accept_manifest(fixture.run_root))
    summary = extract_verified_control_gaps(fixture.run_id, "assessment", [row], resolver=resolver)
    schema = json.loads((ROOT / "docs/schemas/owasp-workbench/owasp-control-gap.schema.json").read_text(encoding="utf-8"))
    jsonschema.validate(summary, schema)
    payload = IndexEvidenceView._normalize_owasp_control_gaps_payload(summary)
    assert summary["verified_gaps_indexed"] == len(payload["gaps"]) == payload["unconfirmed_gap_count"] == 1
    [taken] = payload["gaps"]
    assert (taken["path"], taken["mechanisms"]) == (HANDLER, ["mechanism 1"])

    summary["control_gaps"][0]["failures"][0].pop("end_line")
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(summary, schema)


def test_the_smallest_form_of_an_assessment_still_names_the_function(tmp_path):
    fixture = _fixture(tmp_path)
    _publish(fixture, [failure(fixture, HANDLER, [1, 9], "handle")])
    result = project_and_assemble(fixture)
    [lead] = leads_of(result)
    smallest = compact_control_assessment(lead.control_assessment, 4)
    assert smallest["failure"]["function"] == "handle"
    [summary] = rows_of(result)
    many = {**lead.control_assessment, "failures": summary["failures"] * 300, "failure_count": 300}
    assert len(json.dumps(compact_control_assessment(many, 4))) <= MAX_COMPACTED_CONTROL_BYTES
