"""A failed control becomes a lead, points at the failing code, and its gaps are named and stated once."""
from __future__ import annotations

from copy import deepcopy
import json
import re

import pytest

from appsec_review.inference import ModelResult
from appsec_review.owasp_workbench.engine import extract_verified_control_gaps
from appsec_review.owasp_workbench.evidence import EvidenceResolver
from appsec_review.retrieval import RetrievalCore
from appsec_review.review.scope import accept_manifest
from tests.test_owasp_downstream import _fixture, _record, _references
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, accepted_fixture, execute
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import answer, case, run  # noqa: F401


@pytest.mark.parametrize(("reviewer", "state"), [
    ("other-reviewer", "provisional_independently_assessed"),
    ("inert", "awaiting_independent_verification"),
])
def test_a_fail_without_a_hypothesis_is_a_lead_that_shows_its_state(case, tmp_path, reviewer, state):  # noqa: F811
    served = {"control_assessor": "inert", "independent_reviewer": reviewer}
    result = run(case, tmp_path, lambda request, **_: answer(request, served=served[request.role]))
    row, = result["results"]
    failed = {item["obligation"]["obligation_id"]: item for item in row["obligations"]
              if item["final_outcome"] == "not_satisfied"}
    assert row["lead_eligible"] and len(failed) == 4
    assert {item["obligation_id"] for item in row["observations"]} == set(failed)
    assert len({item["observation_id"] for item in row["observations"]}) == len(row["observations"]) == 4
    for item in row["observations"]:
        source = failed[item["obligation_id"]]
        assert (item["mechanism"], item["evidence"], item["state"]) == (
            source["rationale"], source["contradictory"], state)


def test_a_stated_hypothesis_is_not_doubled_by_the_rationale(case, tmp_path):  # noqa: F811
    stated = {"mechanism": "The name is joined into the query", "severity": "high", "ship_blocking": False}

    def infer(request, **_):
        turn = answer(request).proposal
        for row in turn["results"]:
            row["obligations"][0]["hypotheses"] = [stated]
        return ModelResult(turn, served_model=request.model)

    row, = run(case, tmp_path, infer)["results"]
    first = row["obligations"][0]["obligation"]["obligation_id"]
    assert [item["mechanism"] for item in row["observations"] if item["obligation_id"] == first] == [stated["mechanism"]]
    assert len(row["observations"]) == 4


def test_a_failed_row_points_at_the_failing_code_and_not_at_code_judged_safe(tmp_path):
    fixture = _fixture(tmp_path)
    failing, safe = _references(fixture)
    record = _record(failing, safe)
    record.update(verification_status="independently_assessed", observations=[])
    [failed] = record["obligations"]
    failed["disposition"] = "independently_assessed"
    # The assessor names the safe place first, and says that nothing known ties it to the failing function.
    failed.update(contradictory=[safe, failing], limitations=["Only the client build was read"],
                  citation_checks=[{"reference": safe, "prerequisite_binding": {"kind": "unlinked"}}])
    failed["independent_assessment"].update(outcome="not_satisfied", supporting=[], contradictory=[failing])
    satisfied = deepcopy(failed)
    satisfied["obligation"]["obligation_id"] = "owasp:sql:other"
    satisfied.update(outcome="satisfied", final_outcome="satisfied", supporting=[safe], contradictory=[],
                     rationale="Values are bound here", independent_assessment={"supporting": [safe], "contradictory": []})
    record["obligations"] = [satisfied, failed]
    resolver = EvidenceResolver(RetrievalCore(fixture.runs_dir, fixture.run_id), accept_manifest(fixture.run_root))
    [gap] = extract_verified_control_gaps(fixture.run_id, "assessment", [record], resolver=resolver)["control_gaps"]
    assert gap["subject_spans"][0]["path"] == "svc/api/handler.py" and gap["subject_spans"][0]["start_line"] == 3
    assert len(gap["subject_spans"]) == 2
    assert "Only the client build was read" in gap["limitations"]
    assert gap["mechanisms"] == ["This query call does not bind input"]
    assert gap["cwe_ids"] == ["CWE-89"]


def test_each_gap_is_written_once_and_names_its_component_and_control(tmp_path):
    fixture = accepted_fixture(tmp_path)
    outputs = execute(fixture, ScriptedAssessment(), publish_handoff=True)
    written = {gap["gap_id"]: gap for output in outputs.values() for gap in output.get("gaps", ())}.values()
    # The review has not run yet when the validation units write their gaps.
    assert not [gap for name, output in outputs.items() if name.startswith("validation.")
                for gap in output["gaps"] if gap["reason"] == "reviewer: not_dispatched"]
    assert not [gap for gap in written if re.match(r"(asr:[a-z_]+:)?[0-9a-f]{40,}", gap["reason"])]

    rows = outputs["join.deterministic_join"]["joined"]["results"]
    places = {}
    for row in rows:
        for reason in row["gaps"]:
            places.setdefault(reason, set()).add((row["component_id"], row["control_identity"].rsplit(":", 1)[-1]))
    assert places
    for reason, named in places.items():
        records = [gap for gap in written if gap["reason"] == reason]
        text = "; ".join(gap["scope_id"] for gap in records)
        assert all(component in text and (control in text or " more" in text) for component, control in named)
        assert len({gap["scope_id"] for gap in records}) == len(records)

    final = outputs["publication.publish_handoff"]
    assert {gap["gap_id"] for gap in final["gaps"]} <= {
        gap["gap_id"] for name, output in outputs.items() if name != "publication.publish_handoff"
        for gap in output.get("gaps", ())}
    report = json.loads((fixture.run_root / final["artifact"]["path"]).read_text(encoding="utf-8"))
    assert {gap["reason"] for gap in final["gaps"]} == set(report["gaps"])