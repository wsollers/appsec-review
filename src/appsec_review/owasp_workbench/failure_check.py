"""The second independent check of the failures that the assessor found.

A failed control is only reported as verified when the second verifier, a model of another maker, says so too on code
that it cites itself, whatever the reviewer said. Nothing else is asked again.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from appsec_review.review.verifier_models import model_family, same_model, stand_in_allowed

from .batching import _slice_package_obligations
from .observations import NOT_APPLICABLE, NOT_BY_REVIEWER

NAME = "failure_check"
MISSING = "only one of two verifiers answered"
DISAGREE = "verifiers disagree"
CLAIMED = "failure claimed by one model"
CLAIMED_BY_MAKER = "failure claimed by one maker"
FAILED = "not_satisfied"
MAX_REASON_CHARS = 400


def claimed_failures(accepted: Mapping[str, Sequence[Mapping[str, Any]]]) -> set[tuple[str, str]]:
    """The questions that the assessor's accepted answers fail."""
    return {(row_id, item["obligation"]["obligation_id"]) for row_id, items in accepted.items() for item in items
            if item["outcome"] == FAILED}


def questions_of(packages: Iterable[Mapping[str, Any]], wanted: Iterable[tuple[str, str]]) -> list[Mapping[str, Any]]:
    """The packages cut down to these questions."""
    wanted = set(wanted)
    chosen = []
    for package in packages:
        kept = [item for item in package["proof_obligations"] if (package["row_id"], item["obligation_id"]) in wanted]
        if kept:
            chosen.append(_slice_package_obligations(package, kept))
    return chosen


def batch_of(batch: Mapping[str, Any]) -> dict[str, Any]:
    """The batch with a cell name of its own, so that these calls never share a cell with the review's."""
    return {**batch, "cell_name": f"{batch['batch_id']}-verify"}


def _clip(answer: Mapping[str, Any]) -> str:
    text = " ".join(str(answer.get("rationale") or "; ".join(answer.get("gaps") or ()) or "no reason").split())
    return text if len(text) <= MAX_REASON_CHARS else text[:MAX_REASON_CHARS - 3] + "..."


def stands(answer: Mapping[str, Any]) -> bool:
    """Whether a failure of the assessor is a result: another maker's model failed it too, or no second check was made."""
    record = answer.get(NAME)
    return record is None or record["disposition"] == "independently_assessed" or record["reviewer_agrees"]


def _models(written: Mapping[str, Sequence[str]] | None) -> list[str]:
    return list((written or {}).get("served") or (written or {}).get("asked") or ())


def independent_models(*written: Mapping[str, Sequence[str]] | None) -> bool:
    """Whether these answers are known to come from the models of different makers."""
    makers = [{model_family(model) for model in _models(item)} for item in written]
    return all(makers) and sum(map(len, makers)) == len(set().union(*makers))


def settle(first: dict[str, Any], second: Mapping[str, Any], third: Mapping[str, Any], *, configured: str,
           completion: str, written: Sequence[Mapping[str, Sequence[str]] | None], agrees: bool = True) -> str:
    """The disposition of one failure of the assessor after the second check, which is recorded on the answer.

    ``agrees`` says that the reviewer failed it too, independently. Without that, the failure rests on the second
    verifier alone: if it does not confirm, one model claims the failure and the question is open.

    ``written`` says which models gave the three answers. A model that stands in for the configured one must not have
    given an earlier answer, and must come from another maker than the assessor's and the reviewer's. A reviewer whose
    model is of the assessor's maker, or of an unknown one, does not count as agreeing.
    """
    assessors, reviewers, checkers = map(_models, written)
    unknown = "the assessor's" if not assessors else "the reviewer's" if not reviewers else ""
    own = not agrees or any(same_model(model, other) for model in reviewers for other in assessors)
    agrees = agrees and independent_models(*written[:2])
    answered = "rationale" in third
    independent = bool(checkers) and all(
        not any(same_model(model, other) for other in (*assessors, *reviewers))
        and (same_model(model, configured) or stand_in_allowed(model, (*assessors, *reviewers)))
        and (agrees or bool(assessors) and all(model_family(model) != model_family(other) for other in assessors))
        for model in checkers)
    outcome = third["outcome"]
    if not answered or not independent:
        reason = (f"{completion}: {'; '.join(third['gaps'])}" if not answered
                  else "the second answer came from a model that is not independent")
        disposition, gap = "unresolved", f"{MISSING}: {reason}"
    elif outcome == FAILED:
        disposition, gap = "independently_assessed", ""
    else:
        disposition = "unresolved" if outcome == "cannot_verify" else "dissent"
        gap = f"{DISAGREE}: the reviewer says {second['outcome']}, the second verifier says {outcome}"
    if not agrees:
        reviewer = ("gave no answer" if "rationale" not in second else
                    f"says {second['outcome']}" if second["outcome"] != FAILED else
                    f"failed it too, but the maker of {unknown} model is not known" if unknown else
                    "failed it too, but on " + ("the assessor's own model" if own else "a model of the same maker"))
        if gap:
            counted = answered and independent
            claimed = CLAIMED if own or unknown or second["outcome"] != FAILED else CLAIMED_BY_MAKER
            gap = (f"{claimed}: the reviewer {reviewer}, " + (f"the second verifier says {outcome}" if counted
                                                              else f"no second verifier counts, {reason}"))
            rejected = {second["outcome"], outcome if counted else ""} & {"satisfied", NOT_APPLICABLE}
            disposition = "dissent" if rejected else "unresolved"
        else:
            first["limitations"] = [*first.get("limitations", ()), (
                f"{NOT_BY_REVIEWER}, a second verifier did. The reviewer "
                f"{reviewer}: {_clip(second)}")]
    first[NAME] = {**{key: value for key, value in third.items() if key != "obligation"},
                   "configured_model": configured, "answered_by": checkers, "disposition": disposition,
                   "reviewer_agrees": agrees}
    if gap:
        first["gaps"] = [*first["gaps"], gap]
    return disposition
