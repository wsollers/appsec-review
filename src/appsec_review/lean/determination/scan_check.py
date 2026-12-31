"""Check that a scan which names no commit was made of the reviewed source.

A SARIF file can carry the hash of a file and the text of a region. Where it does, that is compared
with the source under review. A scan of another version can name a line that now has other code, and
its finding must not be judged there.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from functools import cache
import hashlib

from .claims import Claim
from .identity import SnapshotRef, SourceLocation
from .intake import CarriedPlace, CarriedText, SarifRun, SourceTree
from .vocabulary import ClaimGap

_ALGORITHMS = ("sha512", "sha384", "sha256", "sha1", "md5")
_COLUMN_UNITS = (("utf-32-le", 4), ("utf-16-le", 2), ("utf-8", 1))


class SourceBasis(StrEnum):
    """How it is known that a reported place is in the reviewed source, the strongest first."""

    COMMIT = "commit"
    FILE_HASH = "file_hash"
    TEXT = "text"
    TEXT_IN_CHANGED_FILE = "text_in_changed_file"
    NOTHING_TO_COMPARE = "nothing_to_compare"
    DIFFERS = "differs"


class Difference(StrEnum):
    TEXT = "text"
    FILE_HASH = "file_hash"
    NO_SUCH_PLACE = "no_such_place"


_WEAKEST_LAST = list(SourceBasis)
_NOT_CONFIRMED = frozenset({SourceBasis.TEXT_IN_CHANGED_FILE, SourceBasis.NOTHING_TO_COMPARE})


@dataclass(frozen=True, slots=True)
class DifferingPlace:
    path: str
    start_line: int | None
    in_data_flow: bool
    what: Difference


@dataclass(frozen=True, slots=True)
class SourceCheck:
    """How a reported claim was matched to the source, and each place where the scan has other text."""

    basis: SourceBasis
    differs: tuple[DifferingPlace, ...] = ()

    def applied(self, claim: Claim) -> Claim:
        """The claim with what the check found. A place that differs does not keep the digest of the
        text that is there now, because the finding is not about that text."""
        if self.basis in _NOT_CONFIRMED:
            return claim.with_gaps(ClaimGap.SOURCE_VERSION_NOT_CONFIRMED)
        if self.basis is not SourceBasis.DIFFERS:
            return claim
        other = {(row.path, row.start_line, row.in_data_flow) for row in self.differs}

        def place(row: SourceLocation, in_data_flow: bool) -> SourceLocation:
            return replace(row, line_sha256=None) if (row.path, row.start_line, in_data_flow) in other else row

        alert = claim.alert and replace(claim.alert, data_flows=tuple(
            tuple(replace(step, location=place(step.location, True)) if step.location else step for step in flow)
            for flow in claim.alert.data_flows))
        return replace(claim, alert=alert, locations=tuple(place(row, False) for row in claim.locations)).with_gaps(
            ClaimGap.LOCATION_NOT_IN_SNAPSHOT)


def _text(lines: Iterable[str]) -> str:
    """Lines without the spaces around them and without blank lines before and after."""
    return "\n".join(line.strip() for line in lines).strip("\n")


def _between_columns(lines: list[str], carried: CarriedText) -> set[str]:
    """The region cut at its columns. SARIF counts UTF-16 units or characters, and some tools bytes."""
    found = set()
    for encoding, width in _COLUMN_UNITS:
        rows = [row.encode(encoding, "surrogatepass") for row in lines]
        if carried.end_column is not None:
            rows[-1] = rows[-1][:(carried.end_column - 1) * width]
        rows[0] = rows[0][((carried.start_column or 1) - 1) * width:]
        found.add(_text(row.decode(encoding, "replace") for row in rows))
    return found


class _Files:
    """The source's files as text and by hash. Alerts name the same few files again and again."""

    def __init__(self, tree: SourceTree) -> None:
        self.tree = tree
        self.lines = cache(self._lines)
        self.digest = cache(self._digest)

    def _lines(self, path: str) -> list[str]:
        return (self.tree.content(path) or b"").decode("utf-8-sig", "replace").split("\n")

    def _digest(self, path: str, algorithm: str) -> str:
        return hashlib.new(algorithm, self.tree.content(path) or b"", usedforsecurity=False).hexdigest()

    def has(self, path: str, carried: CarriedText) -> bool:
        lines = self.lines(path)[carried.start_line - 1:carried.end_line]
        if not lines or len(lines) <= carried.end_line - carried.start_line:
            return False
        text = _text(carried.text.split("\n"))
        return text == _text(lines) or (
            (carried.start_column, carried.end_column) != (None, None) and text in _between_columns(lines, carried))

    def compare(self, place: CarriedPlace) -> SourceBasis | Difference:
        path = place.location.path
        if not self.tree.locate(place.location)[1]:
            return Difference.NO_SUCH_PLACE
        algorithm = next((name for name in _ALGORITHMS if name in place.hashes), None)
        same_file = None if algorithm is None else self.digest(path, algorithm) == place.hashes[algorithm]
        if same_file:
            return SourceBasis.FILE_HASH
        if place.texts:
            if not all(self.has(path, row) for row in place.texts):
                return Difference.TEXT
            return SourceBasis.TEXT if same_file is None else SourceBasis.TEXT_IN_CHANGED_FILE
        return SourceBasis.NOTHING_TO_COMPARE if same_file is None else Difference.FILE_HASH


def _check(places: Iterable[CarriedPlace], files: _Files) -> SourceCheck:
    """The claim differs if any place does. It is only as certain as the least certain of its own places."""
    own, differs = [], []
    for place in places:
        if place.in_data_flow and files.tree.content(place.location.path) is None:
            continue  # a step through a file that is not part of the source, such as a system header
        found = files.compare(place)
        if isinstance(found, Difference):
            differs.append(DifferingPlace(place.location.path, place.location.start_line, place.in_data_flow, found))
        elif not place.in_data_flow:
            own.append(found)
    if differs:
        return SourceCheck(SourceBasis.DIFFERS, tuple(dict.fromkeys(differs)))
    return SourceCheck(max(own, key=_WEAKEST_LAST.index, default=SourceBasis.NOTHING_TO_COMPARE))


def check_scan(document: Mapping[str, object], claims: Iterable[Claim], snapshot: SnapshotRef,
               tree: SourceTree) -> dict[str, SourceCheck]:
    """The check of each claim about this source, by claim ID. ``claims`` were read from ``document``.

    A run that names this commit is not compared. Claims about another source have no check.
    """
    runs = document["runs"]
    assert isinstance(runs, list)
    files = _Files(tree)
    of_record = {claim.source_finding_id: claim for claim in claims
                 if claim.snapshot is not None and claim.snapshot.same_source(snapshot)}
    found = {}
    for number, raw in enumerate(runs):
        run = SarifRun(raw, f"runs[{number}]")
        for index, result in enumerate(run.raw["results"]):
            if claim := of_record.get(f"{run.where}.results[{index}]"):
                found[claim.claim_id] = (SourceCheck(SourceBasis.COMMIT) if run.revisions
                                         else _check(run.carried(result), files))
    return found
