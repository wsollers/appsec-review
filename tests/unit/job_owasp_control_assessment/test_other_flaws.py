"""A flaw that an answer mentions besides its question blocks a pass of the same kind and becomes a finding to check."""
from __future__ import annotations

import pytest

from appsec_review.inference import ModelResult
from appsec_review.owasp_workbench import other_flaws
from appsec_review.owasp_workbench.assessment import accept_obligations
from appsec_review.owasp_workbench.failures import by_finding, failed_answers, split_failures
from appsec_review.owasp_workbench.observations import BESIDES, besides_observations, dispute_of
from tests.test_owasp_downstream import _fixture, _publish, project_and_assemble
from tests.unit.job_owasp_control_assessment.test_disputed_leads import judged
from tests.unit.job_owasp_control_assessment.test_failure_leads import HANDLER, HELPER, failure, leads_of, one_row
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import case, run  # noqa: F401

INDEX = "Separately, the index loop writes past the end of the index buffer for the last flag."
NULL = "Separately, the pointer is dereferenced without a null check."


@pytest.mark.parametrize("control, text, blocks", [
    ("V1.4.1", INDEX, True),
    ("V1.4.1", "The array index is used without a bounds check.", True),
    ("V1.4.1", "pName is not null-checked before line 4 reads it.", False),
    ("V1.4.1", "The copy uses the size of the buffer.", False),
    # What the sentence says against the flaw is not read.
    ("V1.4.1", "pName is not null-checked (null dereference rather than a buffer overflow).", True),
    ("V1.4.1", "The copy cannot overflow the buffer.", True),
    ("V1.4.1", "An overflow of the buffer is theoretical.", True),
    ("V1.4.1", "The copy has an out-of-bounds read of the source.", True),
    ("V1.4.1", "The callee Store::Save can write past the end of its buffer.", True),
    ("V1.4.1", "Nothing prevents an overflow of the buffer when the index is 8.", True),
    ("V1.4.1", "The copy can overflow the buffer when Config::maxLen exceeds 64.", True),
    ("V1.4.1", "The code writes one byte too many.", True),
    ("V1.4.2", "The addition is not overflow-checked.", True),
    ("V1.4.3", "The second pointer is left dangling.", True),
    ("V8.2.2", "Another branch changes the item without an ownership check.", True),
    ("V8.2.2", INDEX, False),
    ("V1.2.4", INDEX, False),
])
def test_a_flaw_of_the_asked_kind_blocks_whatever_is_said_of_it(control, text, blocks):
    gap = other_flaws.gap(control, ["Unrelated note.", text])
    assert (gap is not None and gap.startswith(other_flaws.GAP)) is blocks


@pytest.mark.parametrize("control, text, held", [
    ("V1.4.1", "There is a use-after-free of m_buf if Close() runs first.", True),
    ("V1.4.1", "Separately, there is a use-after-free of m_buf if Close() runs first.", False),  # becomes a finding
    ("V1.4.1", "The addition is not overflow-checked.", True),
    ("V1.4.1", "m_buf is used while Close() runs.", False),
])
def test_a_flaw_of_another_kind_is_a_finding_or_keeps_the_answer_open(control, text, held):
    gap = other_flaws.gap(control, [text])
    assert (gap is not None and gap.startswith(other_flaws.UNREAD_GAP)) is held
    if "use-after-free" in text and not held:
        assert other_flaws.finding(answered(text, control))["rationale"] == text


@pytest.mark.parametrize("text, kinds", [
    (INDEX, {"bounds"}),
    ("The pointer is dereferenced without a null check, a null dereference rather than a buffer overflow.", {"null"}),
    ("The copy cannot overflow the buffer.", set()),
    ("An overflow of the buffer is theoretical.", set()),
    ("The copy can overflow the buffer.", {"bounds"}),
])
def test_what_a_text_compares_with_or_rules_out_is_no_flaw_it_reports(text, kinds):
    assert other_flaws.kinds(text) == kinds


@pytest.mark.parametrize("text, gaps, noted", [
    ("Separately, the copy can overflow the buffer.", [], True),
    ("The copy can overflow the buffer.", [], False),  # not said to be besides the question
    ("The copy can overflow the buffer.", [other_flaws.GAP + "it"], True),  # but it kept the answer open
    ("Separately, the copy cannot overflow the buffer.", [other_flaws.GAP + "it"], False),
])
def test_which_limitations_become_a_flaw_of_their_own(text, gaps, noted):
    found = other_flaws.of_answers("V1.4.1", {"subject": {"name": "Loader::Load"}}, {
        "assessor": {"limitations": [text], "gaps": gaps}})
    assert found == ([{"text": text, "kinds": ["bounds"], "said_by": ["assessor"], "lead": True}] if noted else [])


def answered(text, control="V1.4.1", second=()):
    cited = {"locator": {"path": "a.cpp", "lines": [3, 4]}}
    apart = {"locator": {"path": "a.cpp", "lines": [30, 40]}}
    question = {"obligation_id": "q", "subject": {
        "name": "copy sink in Loader::Load", "locator": {"path": "a.cpp", "lines": [1, 9]}}}
    first = {"obligation": question, "limitations": [text], "gaps": [], "supporting": [cited, apart], "contradictory": [],
             "independent_assessment": {"limitations": list(second), "gaps": [], "supporting": [cited], "contradictory": []}}
    first[other_flaws.FIELD] = other_flaws.of_answers(control, question, {
        "assessor": first, "independent_reviewer": first["independent_assessment"]})
    return first


def test_the_finding_holds_the_words_and_the_place_of_the_flaw_only():
    answer = answered(INDEX, second=[INDEX, NULL])
    assert [(item["said_by"], item["lead"]) for item in answer[other_flaws.FIELD]] == [
        (["assessor", "independent_reviewer"], True), (["independent_reviewer"], False)]
    found = other_flaws.finding(answer)
    assert found["rationale"] == INDEX and found["besides"] == "q" != found["obligation"]["obligation_id"]
    assert [ref["locator"]["lines"] for ref in found["contradictory"]] == [[3, 4]]
    assert (found["final_outcome"], found["disposition"]) == ("cannot_verify", "unresolved")


@pytest.mark.parametrize("text", [
    NULL, "Separately, the callee Store::Save can write past the end of its buffer.", "The size is a constant."])
def test_a_note_that_is_no_lead_makes_no_finding(text):
    assert other_flaws.finding(answered(text)) is None


def noted(case, tmp_path, *texts):  # noqa: F811
    """All questions are passed by both models, and both note these texts at the first one."""
    judge = judged(case, {role: ["satisfied"] * 4 for role in ("control_assessor", "independent_reviewer")})
    first = next(item["obligation_id"] for item in case[1]["proof_obligations"] if item["supported"])

    def infer(request, **options):
        turn = judge(request, **options).proposal
        for row in turn["results"]:
            for item in row["obligations"]:
                if item["obligation_id"] == first:
                    item["limitations"] = list(texts)
        return ModelResult(turn, served_model=request.model)
    row, = run(case, tmp_path, infer)["results"]
    return row


def test_a_passed_row_keeps_its_result_and_gets_a_finding_to_check(case, tmp_path):  # noqa: F811
    row, plain = noted(case, tmp_path, INDEX), noted(case, tmp_path / "plain")
    assert (row["status"], row["verification_status"]) == (plain["status"], plain["verification_status"])
    assert row["obligations"][0]["final_outcome"] == "satisfied" and plain["observations"] == []
    [found] = row["observations"]
    assert (found["state"], found["mechanism"]) == (BESIDES, INDEX)
    assert row["lead_eligible"]
    assert found["obligation_id"] not in {item["obligation"]["obligation_id"] for item in row["obligations"]}
    assert noted(case, tmp_path / "null", NULL)["observations"] == []


def test_a_finding_to_check_is_a_lead_of_its_own_without_a_verdict(tmp_path):
    fixture = _fixture(tmp_path)
    passed = failure(fixture, HELPER, [1, 4], "helper")
    [answer] = passed["obligations"]
    question = answer["obligation"]
    answer.update(outcome="satisfied", final_outcome="satisfied", disposition="independently_assessed", limitations=[INDEX])
    answer[other_flaws.FIELD] = other_flaws.of_answers("V1.2.4", question, {"assessor": answer})
    passed["observations"] = besides_observations(passed["row_id"], answer)
    row = one_row(failure(fixture, HANDLER, [1, 9], "handle", takes_input=True))
    for name in ("obligations", "observations"):
        row[name] += passed[name]
    assert [dispute_of(item) and dispute_of(item)["reason"] for item in failed_answers(row)] == [None, BESIDES]
    assert len({str(sorted(item.key.items(), key=str)) for item in split_failures(row)}) == 2
    _publish(fixture, [row])
    leads = {lead.path: lead for lead in leads_of(project_and_assemble(fixture))}
    assert set(leads) == {HANDLER, HELPER}
    found = leads[HELPER].control_assessment
    assert leads[HELPER].message.startswith("To be checked, ") and INDEX in leads[HELPER].message
    assert (found["control_status"], found["verification_status"]) == ("cannot_verify", "unresolved")
    assert "verified_gap" not in found and not found.get("cwe_ids")
    assert leads[HANDLER].control_assessment["control_status"] == "not_satisfied"


def test_a_failure_and_the_flaw_that_it_mentions_are_two_findings(tmp_path):
    row = failure(_fixture(tmp_path), HELPER, [1, 4], "helper")
    [answer] = row["obligations"]
    answer["limitations"] = [INDEX]
    answer[other_flaws.FIELD] = other_flaws.of_answers("V1.2.4", answer["obligation"], {"assessor": answer})
    assert len(by_finding(split_failures(row))) == 2


def test_a_flaw_of_the_asked_kind_keeps_the_answer_open(accepted, settings):
    from appsec_review.owasp_workbench.evidence import component_evidence
    from appsec_review.owasp_workbench.obligations import PROCEDURES
    from tests.unit.job_owasp_control_assessment.test_subject_acceptance import package_for, proposal_for

    source = "void Loader::Load(int at) {\n    char text[4];\n    memcpy(text, name, sizeof(text));\n    text[at] = 0;\n}\n"
    boundary = accepted({"a.cpp": source}, languages={"a.cpp": "C++"})
    [item], _ = component_evidence(boundary.resolver, "api", boundary.files, settings)
    package = package_for(item, next(rule for rule in PROCEDURES if rule.control == "V1.4.1"))
    for limits, outcome in (([], "satisfied"), (["The index at is used without a bounds check."], "cannot_verify")):
        [result] = [value for value in accept_obligations(package, proposal_for(
            package, item["reference"], limitations=limits), boundary.resolver) if value["obligation"]["supported"]]
        assert result["outcome"] == outcome, result["gaps"]
        assert any(gap.startswith(other_flaws.GAP) for gap in result["gaps"]) is bool(limits)
