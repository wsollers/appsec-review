"""Keep one failed OWASP question from stopping the assessment, and stop it when most of them fail."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
import copy
import threading
from typing import Any

from appsec_review.inference.errors import error_chain, is_system_fault, shows_machine_fault
from appsec_review.runtime.oom_guard import is_fail_closed_exception
from .evidence import EvidenceLookupError, EvidenceRecordError, redact

PART_FAILED = "part_failed"
MAX_ERROR_CHARS = 300
# A running assessment is only given up on once this many failures make the picture clear.
EARLY_STOP_MINIMUM = 10


class OwaspAssessmentError(RuntimeError):
    """Most of the assessment failed; its results would read as coverage that does not exist."""


class ReceiptIntegrityError(ValueError):
    """A saved answer does not belong to the question it is filed under."""


def containable_failure(error: BaseException) -> bool:
    """Whether the failure concerns one question only: not custody, a stop request, the machine or our own code."""
    if not all(isinstance(item, Exception) and not is_fail_closed_exception(item) for item in error_chain(error)):
        return False
    if isinstance(error, (EvidenceLookupError, EvidenceRecordError)):
        return not shows_machine_fault(error)
    return not is_system_fault(error)


def error_text(error: BaseException) -> str:
    return redact(f"{type(error).__name__}: {error}")[0][:MAX_ERROR_CHARS]


def failed_batch(result: Mapping[str, Any], error: BaseException) -> dict[str, Any]:
    """``result`` (a failed batch) with the reason on each of its rows."""
    value = copy.deepcopy(dict(result))
    for row in value["results"]:
        row["gaps"] = sorted({*row["gaps"], error_text(error)})
    value["contained_failure"] = type(error).__name__
    return value


def unreviewed_batch(validated: Mapping[str, Any], error: BaseException) -> dict[str, Any]:
    """The first pass unchanged, with the failed review named on the rows it should have covered."""
    value = copy.deepcopy(dict(validated))
    for row in value["results"]:
        if any((item.get("obligation") or item).get("supported") for item in row.get("obligations", ())):
            row["gaps"] = sorted({*row["gaps"], f"reviewer: {error_text(error)}"})
    value["contained_failure"] = type(error).__name__
    return value


class FailureTally:
    """Counts failed parts and batches among those that were sent to a model."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.parts = self.failed_parts = self.batches = self.failed_batches = 0

    def add(self, result: Mapping[str, Any]) -> None:
        parts = [part for role in ("worker", "independent_review", "failure_check")
                 for part in (result.get(role) or {}).get("parts", ()) if part.get("dispatch")]
        contained = bool(result.get("contained_failure"))
        with self._lock:
            self.parts += len(parts)
            self.failed_parts += sum(part.get("status") == PART_FAILED for part in parts)
            self.batches += bool(parts) or contained
            self.failed_batches += contained

    def check(self, *, minimum: int = 1) -> None:
        with self._lock:
            for failed, total, what in ((self.failed_parts, self.parts, "requests"),
                                        (self.failed_batches, self.batches, "batches")):
                if failed >= minimum and failed * 2 > total:
                    raise OwaspAssessmentError(f"{failed} of {total} OWASP {what} failed")


def require_mostly_assessed(results: Iterable[Mapping[str, Any]]) -> None:
    tally = FailureTally()
    for result in results:
        tally.add(result)
    tally.check()
