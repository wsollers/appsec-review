"""The leads that an assessed obligation gives, and who found them.

The OWASP job and the index share these rules, so that a published attempt gives the same leads as a new one.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from . import other_flaws
from .standards import digest


DISPUTED = "disputed"
REVIEWER_ONLY = "reviewer_only"
ASSESSOR_NOT_APPLICABLE = "assessor_not_applicable"
# The assessor failed it with a valid citation, and neither the reviewer nor the second verifier confirmed that.
ASSESSOR_ONLY = "assessor_only"
# A model mentioned the flaw in a limitation while it answered another question. Nobody was asked about it.
BESIDES = "besides_the_question"
# On a batch without any answer of the assessor: the verifiers still check what an earlier attempt found.
EARLIER_TO_CHECK = "earlier_failures_to_check"
# How the limitations begin that say on how little a confirmed failure rests.
ALSO_CITES = "the finding also cites"
NOT_BY_REVIEWER = "The independent reviewer did not confirm this failure"
# The question does not fit the code it names. This is neither a pass nor a failure.
NOT_APPLICABLE = "not_applicable"
NOT_APPLICABLE_RULE = (
    "Use not_applicable only if the question does not fit the code it names: the complete named code has none of the "
    "operation, data or interface that the question is about. Example: a question about building a file path, asked "
    "about a function that only removes an item from a list. State in rationale what the code does instead and cite "
    "it in supporting. Code that is protected, unused, incomplete or not shown is not a reason for not_applicable. "
    "An operation that a shown macro expansion turns into nothing in every reviewed build is absent: the label is then "
    "not_applicable, not satisfied."
)
# One answer says satisfied, the other not_applicable: neither saw a fault, but they do not agree on why.
NO_FAILURE_FOUND = "no_failure_found"
_LABELS = {
    DISPUTED: "Disputed, the assessor passed this and the independent reviewer failed it: ",
    REVIEWER_ONLY: "Found by the independent reviewer only, the assessor could not verify it: ",
    ASSESSOR_NOT_APPLICABLE: "Disputed, the assessor said the question does not apply and the independent reviewer "
                             "failed it: ",
    ASSESSOR_ONLY: "Claimed by the assessor only, neither other model confirmed it: ",
    BESIDES: "To be checked, mentioned in an answer to another question about this function and checked by nobody: ",
}


def weakening(limitations: Iterable[Any]) -> list[str]:
    """The limitations of a confirmed failure that whoever builds on it has to know."""
    return [text for text in map(str, limitations) if text.startswith((ALSO_CITES, NOT_BY_REVIEWER))]


def no_failure_found(outcome: Any, review: Any) -> bool:
    """Whether two answers differ only in whether the question applies. Neither a pass nor a dispute."""
    return {outcome, review} == {"satisfied", NOT_APPLICABLE}


def dispute_of(obligation: Mapping[str, Any]) -> dict[str, str] | None:
    """Who said what, if only one of assessor and reviewer failed an obligation and the result does not fail it."""
    if obligation.get("besides"):
        return {"assessor": "not_asked", "independent_reviewer": "not_asked", "reason": BESIDES}
    outcomes = (obligation.get("outcome"), (obligation.get("independent_assessment") or {}).get("outcome"))
    if outcomes == ("satisfied", "not_satisfied") and obligation.get("disposition") == "dissent":
        return {"assessor": "satisfied", "independent_reviewer": "not_satisfied"}
    if outcomes == (NOT_APPLICABLE, "not_satisfied") and obligation.get("disposition") == "dissent":
        return {"assessor": NOT_APPLICABLE, "independent_reviewer": "not_satisfied",
                "reason": ASSESSOR_NOT_APPLICABLE}
    if outcomes == ("cannot_verify", "not_satisfied") and obligation.get("disposition") == "unresolved":
        return {"assessor": "cannot_verify", "independent_reviewer": "not_satisfied", "reason": REVIEWER_ONLY}
    if outcomes[0] == "not_satisfied" and obligation.get("final_outcome") == "cannot_verify":
        return {"assessor": "not_satisfied", "independent_reviewer": str(outcomes[1] or "cannot_verify"),
                "reason": ASSESSOR_ONLY}
    return None


def disputed_answer(obligation: Mapping[str, Any], dispute: Mapping[str, Any]) -> Mapping[str, Any]:
    """The answer that found the disputed failure; only its evidence counts for the lead."""
    return obligation if dispute.get("reason") in {ASSESSOR_ONLY, BESIDES} else obligation["independent_assessment"]


def dispute_label(dispute: Mapping[str, Any] | None) -> str:
    if dispute and dispute.get("reason") == ASSESSOR_ONLY and dispute.get("independent_reviewer") == "not_satisfied":
        return "Claimed by one maker's models only, no other maker's model confirmed it: "
    return _LABELS[dispute.get("reason", DISPUTED)] if dispute else ""


def obligation_observations(row_id: str, obligation: Mapping[str, Any], disposition: str) -> list[dict[str, Any]]:
    """What a failed obligation says is wrong, and where.

    The hypotheses are optional in the answer. Without one the rationale states the mechanism, so that a
    failed obligation always becomes a lead. The state says whether the review confirmed it.
    """
    hypotheses = obligation["hypotheses"]
    if obligation["outcome"] == "not_satisfied" and not any(item["mechanism"].strip() for item in hypotheses):
        hypotheses = [{"mechanism": obligation["rationale"], "severity": "unknown", "ship_blocking": False}]
    obligation_id = obligation["obligation"]["obligation_id"]
    return [{
        **hypothesis, "observation_id": digest({"row": row_id, "hypothesis": hypothesis}
                                               if hypotheses is obligation["hypotheses"] else
                                               {"row": row_id, "obligation": obligation_id}),
        "state": "provisional_independently_assessed" if disposition == "independently_assessed"
                 else "awaiting_independent_verification",
        "obligation_id": obligation_id,
        "evidence": obligation["contradictory"], "verification_outcome": disposition,
    } for hypothesis in hypotheses]


def disputed_observations(row_id: str, obligation: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What only one model says is wrong with an obligation, on that model's evidence.

    The obligation itself stays unverified; only the lead is added, and it says who did not agree.
    """
    dispute = dispute_of(obligation)
    if dispute is None:
        return []
    return [{**item, "observation_id": digest({"observation": item["observation_id"], "dispute": dispute,
                                               "obligation": item["obligation_id"]}),
             "state": dispute["reason"] if dispute.get("reason") in {REVIEWER_ONLY, ASSESSOR_ONLY, BESIDES} else DISPUTED,
             "dispute": dispute}
            for item in obligation_observations(row_id, disputed_answer(obligation, dispute),
                                                obligation["disposition"])]


def besides_observations(row_id: str, obligation: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The flaws that the answers mention besides the question, as one observation that nobody has checked."""
    if (finding := other_flaws.finding(obligation)) is None:
        return []
    evidence, dispute = finding["contradictory"], dispute_of(finding)
    return [{"mechanism": finding["rationale"], "severity": "unknown", "ship_blocking": False,
             "observation_id": digest({"row": row_id, "obligation": finding["obligation"]["obligation_id"]}),
             "state": BESIDES, "obligation_id": finding["obligation"]["obligation_id"], "evidence": evidence,
             "verification_outcome": "unresolved", "dispute": dispute}]


def missing_reviewer_only(row_id: str, obligations: Iterable[Mapping[str, Any]],
                          observations: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The reviewer-only observations that a row does not hold yet, each on cited evidence.

    An attempt published before this rule holds the reviewer's full answer but not the observation.
    """
    present = {item.get("obligation_id") for item in observations
               if (item.get("dispute") or {}).get("reason") == REVIEWER_ONLY}
    return [item for obligation in obligations
            if (dispute_of(obligation) or {}).get("reason") == REVIEWER_ONLY
            and obligation["obligation"]["obligation_id"] not in present
            and obligation["independent_assessment"].get("contradictory")
            for item in disputed_observations(row_id, obligation)]
