"""Whether accepted source history covers a target path, read from the accepted ``history`` shards.

A path without a history record has one of two meanings: its source has history and nothing was recorded
for the path, or its source has no history at all. The ``git-history`` coverage row of each source's
shard already records which one applies; this module only reads it. Reasons are bare reason words, so a
path, server or revision named in a gap's free text never reaches a rank record or a prompt.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any


SHARD_PREFIX = "git-history"
REASON_PREFIX = "history_unavailable:"
NOT_PRODUCED = "producer_unavailable"
PATHS_UNOWNED = "history_paths_unowned"
REASON_NOT_RECORDED = "history_reason_not_recorded"
COVERAGE_PARTIAL = "history_coverage_partial"
_REASON_WORD = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+(?::[A-Za-z0-9_-]{1,64})?")


def _reason_word(texts: Iterable[Any], fallback: str) -> str:
    for text in texts:
        for part in str(text or "").split("; "):
            if len(part) <= 128 and _REASON_WORD.fullmatch(part):
                return part
    return fallback


def _most_common(reasons: Iterable[str]) -> str:
    return min(Counter(reasons).items(), key=lambda item: (-item[1], item[0]))[0]


@dataclass(frozen=True, slots=True)
class HistoryCoverage:
    """Coverage state and reason word of each history source, keyed by its target-relative root."""

    sources: Mapping[str, tuple[str, str | None]]

    def _source(self, path: str) -> tuple[str, str | None]:
        if not self.sources:
            return "unavailable", NOT_PRODUCED
        for parent in (path, *(item.as_posix() for item in PurePosixPath(path).parents)):
            if parent in self.sources:
                return self.sources[parent]
        return "unavailable", PATHS_UNOWNED

    @property
    def names_gaps(self) -> bool:
        """Whether some path can have no history: a source has none, or no source owns the target root."""
        return "." not in self.sources or any(state == "unavailable" for state, _reason in self.sources.values())

    def gap_for(self, path: str) -> str | None:
        """Why ``path`` has no history, or ``None`` when the source that owns it has history."""
        state, reason = self._source(path)
        return reason if state == "unavailable" else None

    def unavailable_reason(self, paths: Iterable[str]) -> str | None:
        """The commonest reason when none of ``paths`` has history (no paths: when no source has any)."""
        rows = [self._source(path) for path in paths] or list(self.sources.values()) or [self._source(".")]
        if any(state != "unavailable" for state, _reason in rows):
            return None
        return _most_common(str(reason) for _state, reason in rows)

    def summary(self, paths: Iterable[str]) -> dict[str, str | None]:
        """``state`` (available, partial or unavailable) and ``reason`` of the history behind ``paths``."""
        paths = list(paths)
        if (reason := self.unavailable_reason(paths)) is not None:
            return {"state": "unavailable", "reason": reason}
        rows = [self._source(path) for path in paths] or list(self.sources.values())
        for wanted in ("unavailable", "partial"):
            if reasons := [str(reason) for state, reason in rows if state == wanted]:
                return {"state": "partial", "reason": _most_common(reasons)}
        return {"state": "available", "reason": None}


def history_coverage(store: Any, shards: Iterable[Mapping[str, Any]]) -> HistoryCoverage:
    """Read each accepted source-history shard's root and ``git-history`` coverage row."""
    sources: dict[str, tuple[str, str | None]] = {}
    for shard in shards:
        shard_id = str(shard.get("shard_id", "default"))
        if not (shard_id == SHARD_PREFIX or shard_id.startswith(SHARD_PREFIX + "-")):
            continue
        # Only a source below the target root has a suffixed shard, and its source id is that root.
        root = "." if shard_id == SHARD_PREFIX else str((shard.get("producer") or {}).get("source_id") or ".")
        rows = {row["area"]: row for row in store.coverage((shard,))}
        row = rows.get("git-history")
        state = str(row["status"]) if row is not None else "complete"
        if state == "unavailable":
            # The hotspot row holds the bare source reason; the history row may hold joined observations.
            texts = [(rows.get("history-hotspots") or {}).get("gap"), row["gap"]]
            sources[root] = state, _reason_word(texts, REASON_NOT_RECORDED)
        elif state == "complete":
            sources[root] = "available", None
        else:
            sources[root] = "partial", _reason_word([row["gap"]], COVERAGE_PARTIAL)
    return HistoryCoverage(sources)
