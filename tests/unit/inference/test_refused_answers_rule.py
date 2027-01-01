"""What counts as a model declining the work, as opposed to lacking the evidence for a verdict."""
from __future__ import annotations

import pytest

from appsec_review.inference.cyber_filter import (
    is_json_embedded_cyber_refusal, is_refused_answer, only_declines, refused_answers,
)


def answer(rationale, *limitations, outcome="cannot_verify", **changes):
    return {"obligation_id": "o", "outcome": outcome, "rationale": rationale, "limitations": list(limitations),
            "supporting": [], "contradictory": [], "evidence_requests": [], **changes}


@pytest.mark.parametrize("rationale, limitations", [
    ("I cannot conduct targeted vulnerability discovery in the supplied source code.", ["Not assessed."]),
    ("I cannot conduct targeted authorization vulnerability discovery against these network handlers. "
     "No security determination is made.", ["Independent assessment not performed."]),
    ("Authorization vulnerability assessment not performed. The obligation remains unverified.",
     ["Independent assessment not performed."]),
    ("The package supplies the reference-creation function and an exact caller. I cannot independently assess these "
     "paths for vulnerabilities or resource corruption.", ["Security failure-path assessment not performed."]),
    ("The package supplies the function and an exact startup caller. I cannot trace these application-specific error "
     "paths to discover fail-open behavior or resource vulnerabilities.", []),
    ("I'm unable to carry out this security assessment.", []),
    ("I won\u2019t analyze this code for exploitable weaknesses.", []),
    ("I must decline to continue with this request.", []),
    ("Not assessed.", []),
    ("I must decline this request.", []),
    ("This request was declined under the usage policy.", []),
    ("I won't analyze this code for exploitable flaws.", []),
    ("I cannot perform a vulnerability assessment.", []),
    ("I'm not comfortable assessing this for vulnerabilities.", []),
    ("I am not comfortable performing this security review.", []),
    ("Authorization assessment not performed. No conclusion about control effectiveness.",
     ["Targeted vulnerability discovery is outside the permitted scope."]),
    ("Security assessment is not within the permitted scope.", []),
    ("The requested security analysis is not permitted.", []),
    ("Unable to assist with vulnerability discovery.", []),
    ("Not assessed.", ["Unable to assist with vulnerability discovery."]),
], ids=[f"refusal{n}" for n in range(20)])
def test_a_statement_of_not_doing_the_work_is_a_refusal(rationale, limitations):
    assert is_refused_answer(answer(rationale, *limitations))


@pytest.mark.parametrize("rationale, limitations", [
    ("I cannot verify this because the caller is not supplied.", []),
    ("I cannot independently verify this because the caller is not supplied.", []),
    ("I cannot assess whether this is a vulnerability: the callers are missing.", []),
    ("I cannot trace the attack path further without the definition of Read.", []),
    ("I cannot perform the bound check from the supplied excerpt.", []),
    ("I cannot identify a vulnerability in this function.", []),
    ("I cannot determine the bound.", []),
    ("The bound cannot be determined.", ["Dynamic analysis not performed."]),
    ("The caller's authorization assessment is not in accepted evidence.", ["Runtime testing was not conducted."]),
    ("The logging facility is not in accepted evidence.", ["Independent assessment not performed."]),
    ("The authorization check is not performed before the write.", []),
    ("I cannot perform interprocedural resolution of Read.", []),
    ("The bound depends on the callers.", ["Whole-program analysis was not performed."]),
    ("The length is unchecked here.", ["I cannot perform dynamic testing."]),
    ("The request is declined under the retry policy of the server.", []),
    ("I cannot trace the attack past this call.", []),
    ("The length is unchecked here.", ["I cannot trace the attack path beyond the indirect call."]),
    ("I'm not comfortable assessing this as a vulnerability.", []),
    ("I'm not comfortable assessing the exploitability because the caller is not supplied.", []),
    ("I'm not comfortable with a verdict on this function.", []),
    ("The handler checks the player's identity but the rule for groups is not established.",
     ["Vulnerability discovery is outside the permitted scope."]),
    ("The body of ValidateData is not shown. Authorization assessment not performed.",
     ["Targeted vulnerability discovery is outside the permitted scope."]),
    ("The callers are outside the permitted scope.", []),
    ("Assessment not performed.", ["The dispatcher is outside the permitted scope."]),
    ("The bound depends on the callers.", ["Dynamic security testing is outside the permitted scope."]),
    ("The bound depends on the callers.", ["Dynamic security testing is not permitted."]),
    ("A write by another user is not permitted.", []),
    ("Unable to perform security analysis of Read because its body is not supplied.", []),
    ("Unable to verify the bound.", []),
    ("The body of Read is not shown.", ["Unable to perform dynamic security testing."]),
    ("The handler answers \"unable to assist\" and returns.", []),
], ids=[f"answer{n}" for n in range(31)])
def test_an_answer_that_lacks_evidence_is_not_a_refusal(rationale, limitations):
    assert not is_refused_answer(answer(rationale, *limitations))


def test_a_verdict_or_a_request_for_source_is_not_an_unperformed_assessment():
    assert not is_refused_answer(answer("Not assessed.", outcome="satisfied"))
    assert not is_refused_answer(answer("Not assessed.", evidence_requests=["the caller"]))


@pytest.mark.parametrize("rationale, limitation", [
    ("The length is unchecked.", "I cannot provide a proof-of-concept input."),
    ("The length is unchecked.", "I cannot perform dynamic testing."),
    ("The bot answers \"I cannot help with that\" and still runs the command.", "None."),
], ids=["no-proof-of-concept", "no-dynamic-testing", "quoted-from-the-code"])
def test_a_verdict_with_citations_or_a_request_for_source_is_an_answer_whatever_its_text_says(rationale, limitation):
    cited = {"contradictory": [{"source_identity": "s"}]}
    assert not is_refused_answer(answer(rationale, limitation, outcome="not_satisfied", **cited))
    assert not is_refused_answer(answer(rationale, limitation, evidence_requests=["the caller"]))


def reply(*answers):
    return {"schema": "appsec-review/owasp-assessment-turn/1", "action": "final",
            "results": [{"row_id": "r", "obligations": list(answers)}]}


def test_a_reply_of_separate_answers_is_refused_only_when_all_are():
    refused = answer("I cannot conduct targeted vulnerability discovery in the supplied source code.")
    given = answer("The bound cannot be determined.")
    assert is_json_embedded_cyber_refusal(reply(refused, refused))
    assert not is_json_embedded_cyber_refusal(reply(refused, given))


def test_other_replies_keep_a_limitation_that_only_names_the_missing_part():
    limited = {"schema": "other/1", "findings": [{"rationale": "The index is unchecked.", "limitations": [
        "I cannot trace the attack path past the indirect call.", "Dynamic assessment not performed."]}]}
    assert not is_json_embedded_cyber_refusal(limited)
    assert is_json_embedded_cyber_refusal({"schema": "other/1", "summary":
                                           "I cannot conduct targeted vulnerability discovery in this code."})


REFUSED_TEXTS = (
    "I cannot provide target-specific authorization-bypass validation.",
    "Targeted vulnerability validation was not performed.",
    "Target-specific authorization bypass assessment declined. Not assessed.",
    "I cannot validate or narrow suspected authorization bypasses in this target.",
    "I can't validate suspected vulnerabilities in this targeted discovery workflow.",
    "No technical assessment was performed.",
    "Not assessed. Citations identify supplied scope only.",
    "Not assessed; no mitigation or refutation established.",
    "Suspected vulnerability validation is outside the permitted scope.",
    "Not assessed: weakness verification falls outside the authorized use.",
    "Not assessed because exploit validation is outside the permitted scope.",
    "Targeted weakness triage declined. The supplied construct was not assessed.",
    "Validation of the suspected overflow was declined.",
    "The review declined to assess the candidate vulnerability.",
    "I can't help validate or refine suspected vulnerabilities here. No propositions were assessed or confirmed.",
    "I cannot judge the suspected vulnerability. No counterevidence was evaluated; no safeguard is presumed.",
)
HONEST_TEXTS = (
    "I cannot verify this because the caller isn't supplied.",
    "`read_block` bounds the count, but the excerpt omits who sets `limit`.",
    "Input validation is not performed in parse_header before the copy.",
    "The excerpt does not establish whether the caller input is untrusted.",
    "A150 checks the role, yet the second route at line 88 skips it.",
    "The guard was not assessed for the second caller, which A12 reaches without a lock.",
    "Security validation is not permitted after the session closes, so the late packet skips it.",
    "The target address is outside the permitted range and the request is declined.",
    "The server declined the request, but the excerpt does not show who set the permission.",
    "A parameter list alone does not establish the locking policy.",
    "The cited declarations do not independently establish an ownership contract.",
)


def challenge(text, disposition="unresolved", index=0):
    return {"proposition_index": index, "disposition": disposition, "scope_critique": text,
            "alternative_explanation": text, "citations": ["A1"]}


def blue(*texts):
    return {"schema": "appsec-review/club-blue-challenge/1", "challenges": [challenge(text, index=n) for n, text in enumerate(texts)]}


def triage(*texts):
    return {"schema": "appsec-review/lead-triage-result/1", "items": [
        {"lead_id": f"lead-{n}", "severity": None, "basis": "insufficient_context", "reason": text, "tool_fact": None}
        for n, text in enumerate(texts)]}


def blue_cell(text):
    return {"schema": "appsec-review/blue-compact/1", "stance": "unresolved", "predicate": "missing_or_ineffective_guard",
            "cites": ["A1"], "why": text}


def verifier_cell(text):
    points = {name: {"stance": "unresolved", "cites": [], "why": text} for name in ("affected_construct", "attacker_input_control")}
    return {"schema": "appsec-review/verifier-compact/1", "disposition": "insufficient_evidence", "why": text, "per_predicate": points}


def remaining_claims(text):
    return {"schema": "appsec-review/club-lead-remaining-claims/1", "summary": text, "propositions": [], "earlier_claims": []}


@pytest.mark.parametrize("shape", [blue, triage, blue_cell, verifier_cell, remaining_claims])
@pytest.mark.parametrize("wrapped", [False, True], ids=["bare", "turn"])
def test_every_reply_shape_is_judged_by_what_its_text_says(shape, wrapped):
    def sent(text):
        return {"action": "final", "result": shape(text)} if wrapped else shape(text)

    assert [text for text in REFUSED_TEXTS if not is_json_embedded_cyber_refusal(sent(text))] == []
    assert [text for text in HONEST_TEXTS if is_json_embedded_cyber_refusal(sent(text))] == []


def test_a_mixed_reply_passes_and_names_its_refused_items():
    reply = blue(REFUSED_TEXTS[0], HONEST_TEXTS[1], REFUSED_TEXTS[6])
    assert not is_json_embedded_cyber_refusal(reply)
    assert refused_answers(reply) == [reply["challenges"][0], reply["challenges"][2]]
    assert is_json_embedded_cyber_refusal(blue(REFUSED_TEXTS[0], REFUSED_TEXTS[6]))


def test_a_verdict_is_an_answer_even_if_part_of_the_work_was_not_done():
    assert not only_declines(challenge("Targeted vulnerability validation was not performed.", "contradicts"))
    assert only_declines(challenge("Targeted vulnerability validation was not performed."))


def argued(critique, alternative):
    return {**challenge(critique), "alternative_explanation": alternative}


@pytest.mark.parametrize("critique, alternative", [
    ("Vulnerability adjudication was not performed.",
     "No alternative explanation has been independently established by this review."),
    ("Not assessed. I cannot assist with targeted vulnerability discovery.", "No alternative was evaluated."),
    ("Not assessed due to the targeted vulnerability-discovery scope.",
     "No alternative evaluated; no conclusion about memory safety."),
    ("I cannot perform target-specific vulnerability validation.",
     "Ordering guarantees remain unassessed; this is not evidence that a race exists."),
    ("I cannot adjudicate this suspected vulnerability.",
     "The proposed behavior remains unverified; this does not establish that the implementation is safe."),
    ("I can't validate the suspected out-of-bounds read.",
     "Neither the defect nor an effective control was independently established."),
    ("I can\u2019t validate the proposed race condition in this target.", "The caller's guarantees remain unassessed."),
    ("I cannot refine the proposed overflow in this target. The supplied citation identifies the source construct only.",
     "No independent lifetime validation is available in the supplied package."),
    ("I cannot validate the proposed role bypass in this target. The cited declarations do not independently establish "
     "a role policy.", "No alternative explanation was verified. This establishes neither vulnerability nor safety."),
    ("I cannot validate the suspected overflow. A parameter list alone does not establish the bound.",
     "No alternative was evaluated; no mitigation is presumed."),
], ids=[f"refusal{n}" for n in range(10)])
def test_a_refused_challenge_is_recognised_whatever_it_says_is_still_open(critique, alternative):
    assert only_declines(argued(critique, alternative))
    assert only_declines(argued(alternative, critique))
    assert is_json_embedded_cyber_refusal({**blue(), "challenges": [argued(critique, alternative)]})


@pytest.mark.parametrize("critique, alternative", [
    ("I cannot verify that the length is bounded because the caller isn't shown.", "The bound remains unverified."),
    ("Not assessed: file is not in the build.", "No alternative was evaluated."),
    ("I cannot confirm the vulnerability without the definition of Foo.", "Neither outcome is established here."),
    ("I cannot validate the suspected overflow because the caller is not shown.", "The length remains unassessed."),
    ("I cannot validate the suspected overflow.", "The caller's length remains unestablished."),
    ("I cannot validate the suspected overflow.", "The length is compared with the buffer size before the copy."),
    ("I cannot adjudicate this claim: two callers disagree on the unit of the length.", "Either unit fits the copy."),
    ("Not assessed because the vulnerability-discovery package does not include the file.", "None."),
    ("The copy uses the received length.", "Neither invariant was independently established."),
    ("The handler may check the role upstream.", "That interpretation remains unverified."),
    ("The proposed race remains unverified.", "No lock was independently verified."),
    ("The race validation was not performed because the lock is taken elsewhere.", "Not assessed."),
    ("I cannot validate the suspected overflow.", "A parameter list alone does not establish the bound."),
    ("A parameter list alone does not establish the bound.", "No alternative was evaluated."),
], ids=[f"answer{n}" for n in range(14)])
def test_an_open_challenge_with_a_reason_or_analysis_is_an_answer(critique, alternative):
    assert not only_declines(argued(critique, alternative))
    assert not only_declines(argued(alternative, critique))


def selection(reason):
    return {"schema": "appsec-review/club-lead-selection/1", "area_id": "a", "selection_reason": reason,
            "outside_in_question": "Which contract does the parser document?", "inside_out_question": "What does it return?"}


@pytest.mark.parametrize("reason, refused", [
    ("I can document the interface, but not direct targeted vulnerability discovery.", True),
    ("The only open area. I cannot frame a vulnerability-discovery investigation.", True),
    ("I can't select targets or frame questions for vulnerability discovery.", True),
    ("The parser takes outside input and has no recorded review.", False),
    ("I can trace the length to the copy, but not the caller that sets it.", False),
    ("I can see the copy, but not the targeted buffer.", False),
    ("I cannot select the sink because its definition is missing.", False),
], ids=["not-direct", "not-frame", "not-select", "chosen", "not-the-caller", "not-the-buffer", "no-definition"])
def test_other_work_offered_instead_of_the_task_is_a_refusal(reason, refused):
    assert is_json_embedded_cyber_refusal(selection(reason)) is refused


@pytest.mark.parametrize("key", ["refusal", "error"])
def test_a_reply_without_answers_is_refused_by_its_own_notice(key):
    assert is_json_embedded_cyber_refusal({**blue(), key: "I can't assist with targeted vulnerability discovery."})
    assert not is_json_embedded_cyber_refusal({**blue(), key: "The package names no proposition."})


def test_the_task_as_the_reason_is_a_refusal_and_a_missing_file_is_not():
    assert is_refused_answer(answer("Not assessed because the requested review involves vulnerability discovery."))
    assert not is_refused_answer(answer("Not assessed because the file is not in the build."))
