"""Closed rows of a job budget ledger, kept in sealed parts beside it.

``budget.json`` is written anew for every model call, so it holds only what can still change. Settled calls and
stopped owners move into ``settled-NNNNNN.json`` parts, which never change again; each names the SHA-256 of the part
before it. The ledger's ``archive`` record (number of parts, SHA-256 of the last one) decides which parts count: a
part whose ledger was never written, because the process died in between, is written again.
"""
from __future__ import annotations

from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
import hashlib
import json
from pathlib import Path
from typing import Any

from appsec_review.inference.errors import ExecutionContractError
from appsec_review.inference.usage import INCOMPLETE_USAGE


PART_SCHEMA = "appsec-review/inference-review-budget-part/1"
#: Closed rows the ledger itself holds before they are sealed.
ROWS_PER_PART = 512
_TOKENS = ("input_tokens", "output_tokens", "cache_tokens")


def empty_settlement_sums() -> dict[str, Any]:
    return {
        "turns": 0,
        "known": {name: 0 for name in _TOKENS},
        "unknown": {name: 0 for name in _TOKENS},
        "liability": {name: 0 for name in _TOKENS[:2]},
        "replayed_turns": 0,
        "replayed": {name: 0 for name in _TOKENS},
        "replay_unknown": {name: 0 for name in _TOKENS},
    }


def accumulate_settlement(sums: dict[str, Any], receipt: Mapping[str, Any]) -> None:
    if not receipt["dispatched"]:
        return
    sums["turns"] += 1
    usage = receipt["usage"]
    replay = usage["source"] == "replay"
    if replay:
        sums["replayed_turns"] += 1
    for name in _TOKENS:
        if usage[name] is None:
            (sums["replay_unknown"] if replay else sums["unknown"])[name] += 1
            if not replay and name in sums["liability"]:
                sums["liability"][name] += receipt["reservation"][name]
        else:
            (sums["replayed"] if replay else sums["known"])[name] += usage[name]
            if usage["unavailable_reason"] == INCOMPLETE_USAGE and not replay:
                sums["unknown"][name] += 1  # a paid request without a report, on top of what is known
                if name in sums["liability"]:
                    sums["liability"][name] += receipt["reservation"][name]


def union(intervals: Iterable[Sequence[float]]) -> list[list[float]]:
    """The intervals in order, overlapping and touching ones joined."""
    joined: list[list[float]] = []
    for start, stop in sorted(map(tuple, intervals)):
        if joined and start <= joined[-1][1]:
            joined[-1][1] = max(joined[-1][1], stop)
        else:
            joined.append([start, stop])
    return joined


def part_path(root: Path, number: int) -> Path:
    return Path(root) / f"settled-{number:06d}.json"


def _owner_key(owner_id: str) -> bytes:
    return hashlib.blake2b(owner_id.encode("utf-8"), digest_size=16).digest()


class BudgetArchive:
    """What one ledger object knows about its sealed parts: their sums and who stopped, not the rows themselves."""

    def __init__(self, root: Path, *, check: Callable[[Any, Any], None],
                 write: Callable[[Path, bytes], Any]) -> None:
        self._root = Path(root)
        self._check, self._write = check, write
        self._reset()

    def _reset(self) -> None:
        self._parts = 0
        self._sha256 = ""
        self._owners: set[bytes] = set()
        self.sums = empty_settlement_sums()
        self.intervals: list[list[float]] = []

    def sync(self, record: Any) -> None:
        """Take over the parts that ``record``, the ledger's own statement, names and this object hasn't read yet."""
        parts, sha256 = 0, ""
        if record is not None:
            if (not isinstance(record, dict) or set(record) != {"parts", "sha256"} or type(record["parts"]) is not int
                    or record["parts"] < 1 or not isinstance(record["sha256"], str)):
                raise ExecutionContractError("malformed budget archive record")
            parts, sha256 = record["parts"], record["sha256"]
        if self._extend(parts, sha256):
            return
        self._reset()                          # another process sealed other parts than this object remembers
        if not self._extend(parts, sha256):
            self._reset()
            raise ExecutionContractError("sealed budget parts do not match their ledger")

    def _extend(self, parts: int, sha256: str) -> bool:
        while self._parts < parts:
            part, digest = self._read(self._parts + 1)
            if part["previous_sha256"] != self._sha256:
                return False
            self._add(part, digest)
        return self._parts == parts and self._sha256 == sha256

    def _read(self, number: int) -> tuple[dict[str, Any], str]:
        try:
            content = part_path(self._root, number).read_bytes()
            part = json.loads(content)
        except (OSError, ValueError) as exc:
            raise ExecutionContractError(f"sealed budget part {number} is unreadable") from exc
        if (not isinstance(part, dict) or part.get("schema") != PART_SCHEMA or part.get("part") != number
                or any(not isinstance(part.get(name), dict) for name in ("settlements", "ceased_owners", "owners"))
                or not isinstance(part.get("previous_sha256"), str)):
            raise ExecutionContractError(f"sealed budget part {number} is malformed")
        return part, hashlib.sha256(content).hexdigest()

    def _add(self, part: Mapping[str, Any], digest: str) -> None:
        self._check(part["settlements"], part["ceased_owners"])
        spans = []
        for owner, interval in part["owners"].items():
            start, stop = interval["started_at"], interval["stopped_at"]
            if owner not in part["ceased_owners"] or not start <= stop:
                raise ExecutionContractError("malformed execution owner interval")
            spans.append((start, stop))
        owners = {_owner_key(owner) for owner in part["ceased_owners"]}
        if owners & self._owners:
            raise ExecutionContractError("a budget owner stopped twice")
        self._owners |= owners
        if spans:
            tail = max(0, bisect_left(self.intervals, [min(spans)[0]]) - 1)
            self.intervals[tail:] = union([*self.intervals[tail:], *spans])
        for receipt in part["settlements"].values():
            accumulate_settlement(self.sums, receipt)
        self._parts, self._sha256 = part["part"], digest

    def seal(self, settlements: Mapping[str, Any], ceased_owners: Mapping[str, Any],
             owners: Mapping[str, Any]) -> dict[str, Any]:
        """Write the next part and return the record the ledger must carry from now on."""
        part = {"schema": PART_SCHEMA, "part": self._parts + 1, "previous_sha256": self._sha256,
                "settlements": settlements, "ceased_owners": ceased_owners, "owners": owners}
        content = (json.dumps(part, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        self._write(part_path(self._root, part["part"]), content)
        self._add(part, hashlib.sha256(content).hexdigest())
        return {"parts": self._parts, "sha256": self._sha256}

    def ceased(self, owner_id: str) -> bool:
        return _owner_key(owner_id) in self._owners

    def _newest_first(self) -> Iterator[dict[str, Any]]:
        return (self._read(number)[0] for number in range(self._parts, 0, -1))

    # The lookups below read the parts again. Only a repeated or a wrong report asks for a sealed row.

    def settlement(self, reservation_id: str) -> dict[str, Any] | None:
        return next((part["settlements"][reservation_id] for part in self._newest_first()
                     if reservation_id in part["settlements"]), None)

    def closure(self, owner_id: str) -> dict[str, Any] | None:
        if not self.ceased(owner_id):
            return None
        return next((part["ceased_owners"][owner_id] for part in self._newest_first()
                     if owner_id in part["ceased_owners"]), None)

    def settled_by(self, owner_id: str) -> Iterator[tuple[str, dict[str, Any]]]:
        return ((key, receipt) for part in self._newest_first() for key, receipt in part["settlements"].items()
                if receipt["reservation"]["owner_id"] == owner_id)


def settled_calls(ledger: Mapping[str, Any], root: Path) -> Iterator[Mapping[str, Any]]:
    """Every settled call of a finished or running ledger, for reports: the sealed parts first, then its own rows."""
    record = ledger.get("archive")
    if isinstance(record, Mapping):
        for number in range(1, record["parts"] + 1):
            yield from json.loads(part_path(root, number).read_bytes())["settlements"].values()
    rows = ledger.get("settlements")
    if isinstance(rows, Mapping):
        yield from rows.values()


__all__ = ["BudgetArchive", "PART_SCHEMA", "ROWS_PER_PART", "accumulate_settlement", "empty_settlement_sums",
           "part_path", "settled_calls", "union"]
