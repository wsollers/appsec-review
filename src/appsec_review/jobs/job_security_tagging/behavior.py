"""Safe projection carried on the primary resolving citation of a behavior assignment.

The tag, basis, subject, producer and citation are ordinary tag-assignment fields.
Keep how the operation was observed separate from how its site was selected.
"""

from collections.abc import Mapping
from typing import Any, Literal, TypedDict


Origin = Literal["scanner_independent", "scanner_derived", "unknown"]
SelectionCards = Mapping[str, tuple[Origin, Mapping[str, Any]]]


class BehaviorEvidence(TypedDict):
    operation: str
    evidence_origin: Origin
    selection_origin: Origin
    function_id: str | None


def behavior_evidence(operation: str, *, evidence_origin: Origin, selection_origin: Origin,
                      function_id: str | None = None) -> BehaviorEvidence:
    return {"operation": operation, "evidence_origin": evidence_origin,
            "selection_origin": selection_origin, "function_id": function_id}
