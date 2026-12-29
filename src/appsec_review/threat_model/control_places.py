"""The functions in which a control was judged, and which of them belong to a flow and to a threat.

Assembly and threat enumeration use the same rule: an operation of the flow lies in the function, the
component does not contradict it, and the threat's template expects the control. The rule looks at
every operation of the flow, never only at the ones its bounded evidence list cites.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence

from appsec_review.threat_model.contract import Basis, EvidenceRef, ExpectedControl, Fact, FactKind

_CITED_LINE = re.compile(r"([^:]+):(\d+)")
_FAILURE_FOUND = "Fix or refute the verified failure of "
_AND_THEN = ". Also: "


@dataclass(frozen=True, slots=True)
class CheckedPlace:
    """A function for which the control assessment and its independent review gave the same answer."""
    path: str
    start_line: int
    end_line: int
    function: str | None
    control_id: str
    component_id: str | None
    evidence: EvidenceRef

    @property
    def key(self) -> tuple[str, str, int]:
        """The same for every component that shares the function."""
        return (self.control_id, self.path, self.start_line)


def operation_of(locator: str) -> tuple[str, int] | None:
    found = _CITED_LINE.match(locator)
    return (found[1].replace("\\", "/"), int(found[2])) if found is not None else None


def cited_operation(reference: EvidenceRef) -> tuple[str, int] | None:
    """The file and first line of the code a citation points at; nothing when it is not about code."""
    return operation_of(reference.locator) if reference.kind == "index_entity" and reference.locator else None


def lines_by_file(operations: Iterable[tuple[str, int] | None]) -> dict[str, list[int]]:
    found: dict[str, set[int]] = {}
    for item in operations:
        if item is not None:
            found.setdefault(item[0], set()).add(item[1])
    return {path: sorted(lines) for path, lines in found.items()}


class PlacesByFile:
    """Judged functions grouped by file, so that a flow only looks at the files it has operations in."""

    def __init__(self, places: Iterable[CheckedPlace]) -> None:
        self._places: dict[str, list[CheckedPlace]] = {}
        for item in places:
            self._places.setdefault(item.path, []).append(item)

    def holding(self, operations: Mapping[str, Sequence[int]]) -> list[CheckedPlace]:
        """The functions in which at least one of the operations starts."""
        found = []
        for path in sorted(self._places.keys() & operations.keys()):
            lines = operations[path]
            for place in self._places[path]:
                first = bisect_left(lines, place.start_line)
                if first < len(lines) and lines[first] <= place.end_line:
                    found.append(place)
        return found


def context_only_source(path: str) -> bool:
    parts = path.replace("\\", "/").casefold().split("/")
    stem = parts[-1].rsplit(".", 1)[0]
    return (not {"test", "tests", "fixtures", "examples", "docs", "__tests__"}.isdisjoint(parts[:-1])
            or stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec")))


def _checked_places(facts: Iterable[Fact], key: str) -> list[CheckedPlace]:
    return sorted((
        CheckedPlace(place["path"], place["start_line"], place["end_line"], place.get("function"),
                     str(fact.attributes.get("control_id")), fact.attributes.get("component_id"), fact.evidence[0])
        for fact in facts if fact.kind is FactKind.MITIGATION_HINT and fact.basis is Basis.VERIFIED_SEMANTIC
        for place in fact.attributes.get(key) or () if not context_only_source(place["path"])
    ), key=lambda item: (item.path, item.start_line, item.end_line, item.control_id, item.evidence.ref))


def judged_places(facts: Sequence[Fact]) -> tuple[PlacesByFile, PlacesByFile]:
    """The functions with a verified control failure, and those in which the control was found satisfied.

    A function that failed is never satisfied as well. An answer says nothing about any other function,
    and a failure that names no function has no place here.
    """
    failed = _checked_places(facts, "failed_places")
    failed_at = {item.key for item in failed}
    passed = [item for item in _checked_places(facts, "passed_places") if item.key not in failed_at]
    return PlacesByFile(failed), PlacesByFile(passed)


def same_control(control_id: str, expected: ExpectedControl) -> bool:
    """Whether ``ASVS:<version>:<requirement>`` is the requirement of the expected control's release."""
    standard, _, rest = control_id.partition(":")
    version, _, requirement = rest.partition(":")
    return (requirement == expected.requirement_id and bool(version)
            and f"{expected.release}-".startswith(f"{standard.lower()}-{version}-"))


def concerning(places: Sequence[CheckedPlace], expected: Iterable[ExpectedControl],
               components: frozenset[str]) -> list[CheckedPlace]:
    """The places whose control is expected and whose component is one of these, where both are known."""
    if not places:
        return []
    wanted = tuple(expected)
    controls = {item for item in {place.control_id for place in places}
                if any(same_control(item, control) for control in wanted)}
    return [item for item in places if item.control_id in controls
            and (not components or not item.component_id or item.component_id in components)]


def failure_of(places: str) -> str:
    """How a control's missing fact starts when the control was found to fail there."""
    return f"{_FAILURE_FOUND}{places}{_AND_THEN}"


def failure_note(missing_fact: str) -> str:
    """The part of a control's missing fact that names a found failure, or nothing."""
    head, then, _ = missing_fact.partition(_AND_THEN)
    return head + then if head.startswith(_FAILURE_FOUND) else ""
