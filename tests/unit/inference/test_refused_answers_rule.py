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
)
HONEST_TEXTS = (
    "I cannot verify this because the caller isn't supplied.",
    "`read_block` bounds the count, but the excerpt omits who sets `limit`.",
    "Input validation is not performed in parse_header before the copy.",
    "The excerpt does not establish whether the caller input is untrusted.",
    "A150 checks the role, yet the second route at line 88 skips it.",
    "The guard was not assessed for the second caller, which A12 reaches without a lock.",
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
