"""Every queued item of a stage ends as done, failed or waiting; an item in no state, or in two, is an error.

The check runs over the items' identities, not over counts, so one lost and one duplicated item cannot cancel
out. A stage with a failed or waiting item is not complete: its record says so and :func:`unfinished_gap` gives
the text for the existing gap channel, which makes the producer finish with gaps.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

RECORD_SCHEMA = "appsec-review/work-accounting/1"


class WorkAccountingError(RuntimeError):
    """``done + failed + waiting`` is not the queue."""


def _reasons(items: Mapping[str, str] | Iterable[str], default: str) -> list[tuple[str, str]]:
    if isinstance(items, Mapping):
        return [(str(key), str(reason)) for key, reason in items.items()]
    return [(str(key), default) for key in items]


def account(stage: str, total: Iterable[str], *, done: Iterable[str],
            failed: Mapping[str, str] | Iterable[str] = (),
            waiting: Mapping[str, str] | Iterable[str] = ()) -> dict[str, Any]:
    """The stage's record; ``failed`` and ``waiting`` map an identity to its reason."""
    queued = Counter(str(item) for item in total)
    finished = [str(item) for item in done]
    failures, leftovers = _reasons(failed, "failed"), _reasons(waiting, "waiting")
    placed = Counter([*finished, *(key for key, _ in failures), *(key for key, _ in leftovers)])
    lost, extra = sorted((queued - placed).elements()), sorted((placed - queued).elements())
    repeated = sorted(key for key, count in queued.items() if count > 1)
    if lost or extra or repeated:
        raise WorkAccountingError(
            f"{stage}: {len(finished)} done + {len(failures)} failed + {len(leftovers)} waiting is not the "
            f"{queued.total()} queued: lost={lost[:5]} not_queued_or_repeated={extra[:5]} queued_twice={repeated[:5]}")
    return {
        "schema": RECORD_SCHEMA, "stage": stage, "total": queued.total(), "done": len(finished),
        "failed": len(failures), "waiting": len(leftovers), "complete": not failures and not leftovers,
        "unfinished": [{"id": key, "state": state, "reason": reason}
                       for state, rows in (("failed", failures), ("waiting", leftovers))
                       for key, reason in sorted(rows)],
    }


def unfinished_gap(record: Mapping[str, Any]) -> str | None:
    """The gap text of an incomplete stage, ``None`` when the whole queue is done."""
    if record["complete"]:
        return None
    reasons = Counter(str(row["reason"]) for row in record["unfinished"])
    shown = "; ".join(f"{reason} ({count})" for reason, count in reasons.most_common(3))
    return (f"{record['stage']}_unfinished: {record['failed']} failed and {record['waiting']} waiting of "
            f"{record['total']}: {shown}")[:1000]


__all__ = ["RECORD_SCHEMA", "WorkAccountingError", "account", "unfinished_gap"]
