"""Which code the comparison of a function ran, in line numbers of the current source.

A comparison says something about the code that its agreed inputs ran and nothing about the rest. The model of the
rest can be wrong without any sign of it, so a refutation may not rest on it at the claimed place.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .identity import SnapshotRef, SourceLocation
from .inventory import CodeLines, FunctionFingerprint
from .model import ComparedPlaces, FunctionCorrespondence
from .result import ComparedLines

_NAMED_PLACES = 3


@dataclass(frozen=True, slots=True)
class Placed:
    """The recorded lines of a function. ``lost`` has those that nobody can find in the current source, as they were."""

    rows: tuple[ComparedPlaces, ...]
    lost: tuple[ComparedPlaces, ...] = ()

    def of(self, path: str) -> ComparedPlaces:
        return next((row for row in self.rows if row.source_path == path), ComparedPlaces(path, (), ()))


def placed(record: FunctionCorrespondence, row: FunctionFingerprint, snapshot: SnapshotRef) -> Placed | None:
    """The lines that a record has, moved with the function. None if it has none that can be used.

    A record is kept while the function's code stays the same, and the lines around it can change. Its own lines have
    then only moved if their text is the same. Nothing says that about lines elsewhere.
    """
    tested = record.tested
    if tested is None or tested.places is None:
        return None
    if record.snapshot.same_source(snapshot):
        return Placed(tested.places)
    then = tested.written_at
    if then is None or row.start_line is None or (
            then.source_path, then.source_text_sha256) != (row.source_path, row.source_text_sha256):
        return None
    moved, rows, lost = row.start_line - then.start_line, [], []
    for places in tested.places:
        own = range(then.start_line, then.end_line + 1) if places.source_path == then.source_path else range(0)
        for lines, inside in ((rows, True), (lost, False)):
            kept = [tuple(line + moved * inside for line in found if (line in own) is inside)
                    for found in (places.reached, places.not_reached)]
            if any(kept):
                lines.append(ComparedPlaces(places.source_path, *kept))
    return Placed(tuple(rows), tuple(lost))


def compared_lines(record: FunctionCorrespondence, row: FunctionFingerprint,
                   snapshot: SnapshotRef) -> ComparedLines | None:
    """The code of a function that its comparison left out. None if nothing usable was recorded."""
    found = placed(record, row, snapshot)
    if found is None or record.tested is None:
        return None
    missed, partly = list[CodeLines](), list[CodeLines]()
    for places in found.rows:
        reached, not_reached = set(places.reached), set(places.not_reached)
        coded = sorted(reached | not_reached)
        missed.extend(ranges(places.source_path, not_reached - reached, coded))
        partly.extend(ranges(places.source_path, not_reached & reached, coded))
    return ComparedLines(tuple(missed), tuple(partly), tuple(sorted({row.source_path for row in found.lost})),
                         record.tested.returned)


def ranges(path: str, lines: Iterable[int], coded: Iterable[int] | None = None) -> Iterator[CodeLines]:
    """The lines as ranges. With ``coded``, a range goes on across lines that are not in it, such as a comment."""
    wanted = set(lines)
    if not wanted:
        return
    first = last = None
    for line in coded if coded is not None else range(min(wanted), max(wanted) + 1):
        if line in wanted:
            first, last = first or line, line
        elif first and last:
            yield CodeLines(path, first, last)
            first = last = None
    if first and last:
        yield CodeLines(path, first, last)


@dataclass(frozen=True, slots=True)
class ClaimedCode:
    """What the comparison of one function ran of a claimed place.

    ``whole`` says that the claim is about the function as a whole. ``problem`` says why the comparison doesn't
    support a refutation. ``coded`` are the claimed lines with code.
    """

    whole: bool
    problem: str | None
    coded: frozenset[int] = frozenset()


def claimed_code(place: SourceLocation, name: str, row: FunctionFingerprint, found: Placed | None) -> ClaimedCode:
    """Whether agreed inputs ran the claimed code of a function.

    All code of a claimed line has to have run: ``if (p) free(p);`` can have a wrong model although every call runs a
    part of it. A place that only names the function, or that ends before its first line with code, is about the whole
    function, because a vague claim can't be easier to refute than an exact one. The line where a function begins
    counts as run on every call, so on its own it shows nothing.
    """
    if found is None:
        return ClaimedCode(False, f"nothing shows which lines of {name} its comparison ran")
    here, lines = found.of(place.path), _lines(place)
    begins = row.start_line if row.source_path == place.path else None
    recorded = {*here.reached, *here.not_reached}
    coded = recorded - {begins}
    if coded.intersection(lines):
        return ClaimedCode(False, _left_out(name, [here], lines), frozenset(recorded.intersection(lines)))
    if not _about_all(lines, row, place.path, coded):
        text = _text(place.path, lines[0], lines[-1])
        if any(places.source_path == place.path for places in found.lost):
            return ClaimedCode(False, f"the comparison of {name} was made in an earlier snapshot, and nothing shows whether "
                                      f"it ran the code that is now at {text}")
        return ClaimedCode(False, f"the comparison of {name} recorded no code at {text}")
    everywhere = (*found.rows, *found.lost)
    if left := _left_out(name, everywhere):
        return ClaimedCode(True, f"the claim is about all of {name}, but {left}")
    if not any(places.reached for places in everywhere):
        return ClaimedCode(True, f"the comparison of {name} recorded no code that it ran")
    return ClaimedCode(True, None, frozenset(lines))


def _lines(place: SourceLocation) -> range:
    return range(0) if place.start_line is None else range(place.start_line, (place.end_line or place.start_line) + 1)


def _about_all(lines: range, row: FunctionFingerprint, path: str, coded: Iterable[int]) -> bool:
    """Whether a place without recorded code is about the function as such.

    It is if it gives no lines or none of the function's, which was then found by its name, and if it ends before the
    first line with code.
    """
    if not lines:
        return True
    if row.source_path == path and row.start_line is not None and row.end_line is not None \
            and row.start_line <= lines[-1] and lines[0] <= row.end_line:
        begins, ends = row.start_line, row.end_line
        return lines[-1] < min((line for line in coded if begins <= line <= ends), default=begins + 1)
    return not any(code.source_path == path and code.start_line <= lines[-1] and lines[0] <= code.end_line
                   for code in row.code_elsewhere)


def _left_out(name: str, found: Iterable[ComparedPlaces], lines: Iterable[int] | None = None) -> str | None:
    """The code that no agreed input ran, or None. Lines of which a part ran are named apart from the others."""
    never, partly = list[CodeLines](), list[CodeLines]()
    for places in found:
        reached, left = {*places.reached}, {*places.not_reached}
        coded = sorted(reached | left)
        left = left if lines is None else left.intersection(lines)
        never.extend(ranges(places.source_path, left - reached, coded))
        partly.extend(ranges(places.source_path, left & reached, coded))
    return ", and ".join(text + _named(rows) for text, rows in (
        (f"no agreed input of the comparison of {name} ran ", never),
        (f"the agreed inputs of the comparison of {name} ran only a part of ", partly)) if rows) or None


def _named(left: list[CodeLines]) -> str:
    named = ", ".join(_text(row.source_path, row.start_line, row.end_line) for row in left[:_NAMED_PLACES])
    return named + (f" and {len(left) - _NAMED_PLACES} more places" if len(left) > _NAMED_PLACES else "")


def _text(path: str, first: int, last: int) -> str:
    return f"{path}:{first}" + (f"-{last}" if last > first else "")
