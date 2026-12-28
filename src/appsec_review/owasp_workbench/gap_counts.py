"""Coverage gaps as a request states them: a count per reason, and the few that touch an asked function.

A large component has thousands of gap lines, one per place a scan could not read. Written out they fill the
request and leave no room for source. The finding package and the run's own record keep every line.
"""
from __future__ import annotations

from collections import Counter
import re
from typing import Any, Iterable, Mapping, Sequence

MAX_WHOLE = 12  # a list this short is sent as it is
MAX_REASONS = 12
MAX_CONCERNING = 6
_MAX_CHARS = 300

_PLACE = re.compile(r"(?P<path>[^;:]*?[^;:/\\\s]\.[A-Za-z0-9_+]{1,8}): (?P<gap>.*)", re.DOTALL)
_JOINED = re.compile(r"; (?=[^;:]*?[^;:/\\\s]\.[A-Za-z0-9_+]{1,8}: )")
_LINES = re.compile(r"\blines? (\d+)(?:-(\d+))?")
_NUMBER = re.compile(r"\d+")

Asked = Mapping[str, Sequence[tuple[int, int]]]


def asked_places(packages: Iterable[Mapping[str, Any]]) -> dict[str, list[tuple[int, int]]]:
    """The lines of the functions that supported questions ask about, by path."""
    places: dict[str, list[tuple[int, int]]] = {}
    for package in packages:
        for item in package.get("proof_obligations", ()):
            locator = (item.get("subject") or {}).get("locator") if item.get("supported") else None
            if locator and locator.get("path") and len(locator.get("lines") or ()) == 2:
                places.setdefault(locator["path"], []).append(tuple(locator["lines"]))
    return places


def condensed(gaps: Sequence[Any], asked: Asked, *, prefix: str = "") -> list[str]:
    """``gaps`` with the lines that touch no asked function counted per reason; a short list is unchanged."""
    lines = [str(gap) for gap in gaps]
    if len(lines) <= MAX_WHOLE:
        return lines
    concerning: list[str] = []
    counted: Counter[str] = Counter()
    example: dict[str, str] = {}
    for line in lines:
        text = line.removeprefix(prefix)
        place = _PLACE.fullmatch(text)
        if place and _touches(place["gap"], asked.get(place["path"], ())) and len(concerning) < MAX_CONCERNING:
            concerning.append(text[:_MAX_CHARS])
            continue
        reason = _NUMBER.sub("N", place["gap"] if place else text)[:_MAX_CHARS]
        counted[reason] += 1
        example.setdefault(reason, text[:_MAX_CHARS])
    # Whether a record is ambiguous is read from its gaps, so that reason is always among the kept ones.
    ranked = sorted(counted.items(), key=lambda item: ("ambiguous" not in item[0].lower(), -item[1], item[0]))
    kept = [example[reason] if count == 1 else f"{count} gaps like this, each in other lines or files: {reason}"
            for reason, count in ranked[:MAX_REASONS]]
    if rest := ranked[MAX_REASONS:]:
        kept.append(f"{sum(count for _, count in rest)} more gaps for {len(rest)} other reasons")
    return [*concerning, *kept, f"{len(lines)} gaps in all; the record of the review run lists each one"]


def with_condensed_gaps(record: Mapping[str, Any], asked: Asked) -> Mapping[str, Any]:
    """An evidence record carries every gap of its index shard; the request gets them condensed."""
    gaps = record.get("limitations")
    return ({**record, "limitations": condensed(gaps, asked)}
            if isinstance(gaps, (list, tuple)) and len(gaps) > MAX_WHOLE else record)


def condensed_reason(reason: str, asked: Asked) -> str:
    """The same for gaps that are joined to one text."""
    parts = _JOINED.split(reason)
    return "; ".join(condensed(parts, asked)) if len(parts) > MAX_WHOLE else reason


def _touches(gap: str, spans: Sequence[tuple[int, int]]) -> bool:
    if not spans:
        return False
    named = [(int(first), int(last or first)) for first, last in _LINES.findall(gap)]
    return any(first <= end and start <= last for first, last in named for start, end in spans)
