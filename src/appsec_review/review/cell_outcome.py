"""How one review cell ended, apart from the code that runs it, for code that only reads the outcome."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from appsec_review.inference.errors import ExecutionLimit
from appsec_review.review.models import CellRecord, Gap


class CellBudgetExceeded(ExecutionLimit):
    """Raised by an infer wrapper when a cell reaches its wall-clock deadline or token cap.

    The cell ends ``timed_out`` with a ``budget_gap``; it is never retried.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = str(reason)[:200]


class CellNotLaunched(CellBudgetExceeded):
    """No reusable result exists and the caller forbids a fresh cell execution."""


@dataclass(frozen=True, slots=True)
class CellOutcome:
    record: CellRecord
    result: Mapping[str, Any] | None
    gaps: tuple[Gap, ...]
    security_events: tuple[Mapping[str, Any], ...]
    receipt_paths: tuple[Path, ...]
    reused: bool
    counts: Mapping[str, int | None]
    # How a reused outcome was obtained: "receipt" (this cell's own earlier attempt) or "memo" (another
    # cell's revalidated result, review/result_cache.py); ``None`` when the cell ran.
    reuse_source: str | None = None
    # The memo lookup for a memoized cell: "hit", "miss" or "unavailable"; ``None`` when not consulted.
    memo_status: str | None = None
    # The model behind ``result``: another one than the cell's when a refusal or a timeout moved the call.
    answered_model: str | None = None
    # Which models refused before that answer, or refused without any other model answering.
    refusal_fallback: Mapping[str, Any] | None = None
    # The cell failed because its last request was refused and nothing answered it.
    refused: bool = False
    # The cell failed because the provider gave no answer to its last request, also after the retries.
    no_answer: bool = False


__all__ = ["CellBudgetExceeded", "CellNotLaunched", "CellOutcome"]
