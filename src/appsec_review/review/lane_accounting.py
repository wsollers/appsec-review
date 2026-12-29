"""Which packages and claims of one review lane are finished, over their identities (``runtime.work_accounting``)."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from typing import Any

from appsec_review.review.models import CellRecord, CellStatus, Role
from appsec_review.runtime.work_accounting import account


def _unfinished(cells: Iterable[CellRecord], details: Mapping[str, str], failed: dict[str, str],
                waiting: dict[str, str], key: str) -> None:
    open_cells = [cell for cell in cells if cell.status is not CellStatus.SUCCEEDED]
    broken = [cell for cell in open_cells if cell.status is not CellStatus.NOT_LAUNCHED]
    reason = next((details[gap] for cell in (broken or open_cells) for gap in cell.gap_ids if gap in details), "")
    (failed if broken else waiting)[key] = (reason or "no result")[:200]


def lane_accounting(lane: str, *, packages: Iterable[str], claims: Iterable[str], cells: Iterable[CellRecord],
                    judging: Mapping[str, Mapping[str, Any]], rejected: Iterable[str] = (), unanswered: Iterable[str] = (),
                    package_reasons: Mapping[str, str] | None = None,
                    gap_details: Mapping[str, str] | None = None) -> dict[str, dict[str, Any]]:
    """``packages`` and ``claims`` are the queues; the cells' terminal records decide the state of each entry.

    A package is done when every analysis cell of it succeeded; one failed or skipped hunter leaves it unfinished
    even though the others reported. A claim is done when its citations were rejected, when it needed no check, or
    when an independent verifier succeeded and a selected judge gave a verdict. ``unanswered`` names the claims for
    which one of several configured verifiers gave no answer; they are not done.
    """
    details, reasons = gap_details or {}, package_reasons or {}
    analysis: dict[str, list[CellRecord]] = defaultdict(list)
    checks: dict[str, list[CellRecord]] = defaultdict(list)
    for cell in cells:
        if cell.claim_id is None:
            analysis[cell.package_id].append(cell)
        else:
            checks[cell.claim_id].append(cell)
    queue = list(packages)
    done: list[str] = []
    failed: dict[str, str] = {}
    waiting: dict[str, str] = {}
    for package_id in sorted(set(queue) | set(analysis)):
        records = analysis.get(package_id, [])
        if records and all(cell.status is CellStatus.SUCCEEDED for cell in records):
            done.append(package_id)
        elif records:
            _unfinished(records, details, failed, waiting, package_id)
        else:
            failed[package_id] = reasons.get(package_id, "no analysis cell ran")[:200]
    result = {"packages": account(f"{lane}_packages", queue, done=done, failed=failed, waiting=waiting)}

    proposed, refused, incomplete = list(claims), set(rejected), set(unanswered)
    done, failed, waiting = [], {}, {}
    for claim_id in proposed:
        records = checks.get(claim_id, [])
        judge = judging.get(claim_id) or {}
        verified = claim_id not in incomplete and any(
            cell.role is Role.INDEPENDENT_VERIFIER and cell.status is CellStatus.SUCCEEDED for cell in records)
        judged = not judge.get("selected") or any(row.get("verdict") for row in judge.get("results", ()))
        if (verified and judged) or (not records and (claim_id in refused or judge.get("selected") is False)):
            done.append(claim_id)
        elif records:
            _unfinished(records, details, failed, waiting, claim_id)
        else:
            waiting[claim_id] = "no verification cell ran"
    result["claims"] = account(f"{lane}_claims", proposed, done=done, failed=failed, waiting=waiting)
    return result


__all__ = ["lane_accounting"]
