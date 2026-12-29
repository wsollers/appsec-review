"""The second independent check of the failures on which assessor and reviewer agree.

A failed control is only reported as verified when both independent verifiers, the reviewer and one of another model,
say so on code that they cite themselves. Nothing else is asked again.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from appsec_review.review.verifier_models import same_model, stand_in_allowed

from .batching import _slice_package_obligations

NAME = "failure_check"
MISSING = "only one of two verifiers answered"
DISAGREE = "verifiers disagree"
FAILED = "not_satisfied"


def agreed_failures(packages: Sequence[Mapping[str, Any]], worker: Mapping[str, Any],
                    reviewer: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The packages cut down to the questions that both answers fail."""
    assessor, review = ({(row["row_id"], item["obligation_id"])
                         for row in (outcome.get("proposal") or {}).get("results", ())
                         for item in row["obligations"] if item["outcome"] == FAILED}
                        for outcome in (worker, reviewer))
    chosen = []
    for package in packages:
        kept = [item for item in package["proof_obligations"]
                if (package["row_id"], item["obligation_id"]) in assessor & review]
        if kept:
            chosen.append(_slice_package_obligations(package, kept))
    return chosen


def batch_of(batch: Mapping[str, Any]) -> dict[str, Any]:
    """The batch with a cell name of its own, so that these calls never share a cell with the review's."""
    return {**batch, "cell_name": f"{batch['batch_id']}-verify"}


def _models(written: Mapping[str, Sequence[str]] | None) -> list[str]:
    return list((written or {}).get("served") or (written or {}).get("asked") or ())


def settle(first: dict[str, Any], second: Mapping[str, Any], third: Mapping[str, Any], *, configured: str,
           completion: str, written: Sequence[Mapping[str, Sequence[str]] | None]) -> str:
    """The disposition of one agreed failure after the second check, which is recorded on the answer.

    ``written`` says which models gave the three answers. A model that stands in for the configured one must not have
    given an earlier answer, and must come from another maker than the assessor's and the reviewer's.
    """
    assessors, reviewers, checkers = map(_models, written)
    answered = "rationale" in third
    independent = bool(checkers) and all(
        not any(same_model(model, other) for other in (*assessors, *reviewers))
        and (same_model(model, configured) or stand_in_allowed(model, (*assessors, *reviewers))) for model in checkers)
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
    first[NAME] = {**{key: value for key, value in third.items() if key != "obligation"},
                   "configured_model": configured, "answered_by": checkers, "disposition": disposition}
    if gap:
        first["gaps"] = [*first["gaps"], gap]
    return disposition
