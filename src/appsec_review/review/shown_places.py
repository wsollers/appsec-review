"""Which places of an issue the reports and trackers show, and in which order.

The finder may name the wrong function. So the place that a verifier or a judge cited itself comes first, provided that it
confirmed the issue. Only an open line that the rating and another verifier name goes before one that is away from the
rating's lines. Then come the places that the issue gate judged, those that keep the issue open before those that are
only held. The finder's place is kept as "first reported at" when another line is shown first. A place that was set aside
for the issue is listed apart with the reason, and its text never says that anything is wrong there. A run whose gate
recorded no places has nothing here, and its reports show the finder's places.
``docs/architecture/filtered-issue-stream.md`` describes the places.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from itertools import chain
from pathlib import Path
from typing import Any, NamedTuple

from appsec_review.machine_faults import raise_machine_fault
from appsec_review.storage.rows import read_document

from .cited_places import Citation, Citations, Cited, Span
from .issue_gate import EVIDENCE, FINDER, RATING
from .issue_stream import (
    REACHABILITY_STATES, RECORDS_FILE, IssueRecord, artifact_files, gate_records, read_records, rows_so_far,
)
from .verifier_pair import VerifierResult

_PLACE = re.compile(r"^(?P<path>.+?):(?P<start>\d+)(?:-(?P<end>\d+))?(?:#.*)?$")
_DRIVE = re.compile(r"^[A-Za-z]:")

VERIFIED, GATE = "verified", "gate"
#: How many places are shown, and how many of them only because they were verified.
SHOWN, SHOWN_VERIFIED = 4, 3
#: Two lines this close are one place to a reader. A range of ``LONG`` lines or more is too wide to be one.
NEAR, LONG = 3, 60
#: How many gaps are named one by one.
NAMED_GAPS = 20
FIRST_REPORTED, SET_ASIDE = "First reported at", "Set aside for this issue"
#: Why the gate didn't count a place. None of them says that the code there is safe or that it isn't.
NOTES: Mapping[str, str] = {
    "not_reachable": "the reachability check found that untrusted input doesn't get here",
    "set_aside_by_model": "a model judged that untrusted input doesn't get here",
    "no_route_found": "no route from untrusted input to here was found",
    "missing_fact": "no complete route from untrusted input to here was found, a named fact is missing",
    "file_not_built": "no route was checked, the file is in no analysed build",
    "file_not_parsed": "no route was checked, the file could not be parsed",
}
NOT_CONFIRMED = "cited by a verifier or judge that gave no clear confirmation"
OUTSIDE, NEGATIVE = "path outside the target", "negative line number"
UNREADABLE = "The issue gate's places of this issue can't be read, so the reported ones are shown"
_ORDER = ({FINDER, RATING}, {RATING}, {FINDER}, {EVIDENCE})


@dataclass(frozen=True, slots=True)
class ShownPlace:
    """A place in the source. ``line`` is 0 if only the file is known. ``note`` says what a reader has to know about the place.

    ``any_case``: the issue has Windows paths, so upper and lower case make no difference.
    """

    path: str
    line: int = 0
    end_line: int = 0
    function: str = ""
    source: str = GATE
    note: str = ""
    any_case: bool = False

    @property
    def at(self) -> str:
        return f"{self.path}:{self.line}" if self.line else self.path

    @property
    def text(self) -> str:
        return f"{self.at} ({self.note})" if self.note else self.at

    @property
    def location(self) -> dict[str, Any]:
        """As the reports write a location. A file without a line has none."""
        return {"path": self.path, **({"start_line": self.line, "end_line": self.end_line} if self.line else {}),
                **({"function": self.function} if self.function else {})}

    @property
    def length(self) -> int:
        return max(0, self.end_line - self.line)

    def in_file(self, path: str) -> bool:
        """Whether a location with this path, as any tool may write it, is in the place's file."""
        clean = target_path(path)
        return clean == self.path or clean is not None and (self.any_case or "\\" in path) and (
            clean.casefold() == self.path.casefold())

    def overlaps(self, path: str, start: int, end: int) -> bool:
        return self.line <= max(start, end) and start <= max(self.line, self.end_line) and self.in_file(path)

    def covers(self, path: str, start: int, end: int) -> bool:
        """Whether a reader who gets this place misses nothing without the other one. A wide range doesn't cover a line in it."""
        near = self.line == start or self.length < LONG and abs(self.line - start) <= NEAR
        return self.overlaps(path, start, end) and (near or self.length <= max(0, end - start))

    @property
    def span(self) -> Span:
        return self.path, self.line, self.end_line


@dataclass(frozen=True, slots=True)
class ShownPlaces:
    """``places`` is empty if every place was set aside or none can be read. The reader then keeps the finder's, with the remarks.

    ``more`` places of the issue didn't fit in. ``dropped`` says why a place can't be shown, ``gaps`` what couldn't be read.
    """

    places: tuple[ShownPlace, ...] = ()
    first_reported_at: ShownPlace | None = None
    ruled_out: tuple[ShownPlace, ...] = ()
    more: int = 0
    dropped: tuple[str, ...] = ()
    gaps: tuple[str, ...] = ()

    def ruled_out_at(self, path: str, line: int) -> bool:
        """Whether this place was set aside while others weren't."""
        return bool(self.places) and any(place.overlaps(path, line, line) for place in self.ruled_out)

    def remarks(self) -> list[str]:
        """What a reader has to know next to the places: where the issue was first reported and what was set aside, and why."""
        found = [f"{place.at}: {place.note}." for place in self.places if place.note]
        first = self.first_reported_at
        if first:
            found.append(f"{FIRST_REPORTED} {first.at}." + (f" {SET_ASIDE}: {first.note}." if first.note else ""))
        found += [f"{SET_ASIDE}: {place.text}." for place in self.ruled_out
                  if not (first and first.note and place.overlaps(*first.span))]
        if self.more:
            found.append(f"The issue has {self.more} more place{'s' * (self.more > 1)} that can't be listed here.")
        return found + [f"{text}." for text in (*self.dropped, *self.gaps)]

    def view(self) -> dict[str, Any]:
        return asdict(self) | {name: [asdict(place) for place in getattr(self, name)] for name in ("places", "ruled_out")} | {
            "dropped": list(self.dropped), "gaps": list(self.gaps)}

    @classmethod
    def from_view(cls, row: Mapping[str, Any]) -> ShownPlaces:
        first = row["first_reported_at"]
        return cls(tuple(ShownPlace(**place) for place in row["places"]), ShownPlace(**first) if first else None,
                   tuple(ShownPlace(**place) for place in row["ruled_out"]), row["more"], tuple(row["dropped"]), tuple(row["gaps"]))


class PlacesByClaim(dict[str, ShownPlaces]):
    """The places to show by claim. ``gaps`` names what couldn't be read, also what belongs to no claim."""

    def __init__(self, places: Mapping[str, ShownPlaces] | None = None, unassigned: Iterable[str] = ()) -> None:
        super().__init__(places or {})
        found = [f"{text} ({claim_id})" for claim_id, shown in sorted(self.items()) for text in shown.gaps]
        gaps = [*dict.fromkeys(unassigned), *found]
        self.gaps = tuple(f"places_in_reports: {text}" for text in gaps[:NAMED_GAPS])
        if len(gaps) > NAMED_GAPS:
            self.gaps += (f"places_in_reports: {len(gaps) - NAMED_GAPS} more places can't be read",)


def target_path(path: str) -> str | None:
    """The path below the root of the target with ``/`` between its parts, or None if it leads out of the target."""
    text = path.replace("\\", "/")
    parts = [part for part in text.split("/") if part not in ("", ".")]
    return None if not parts or text.startswith("/") or _DRIVE.match(text) or ".." in parts else "/".join(parts)


def _is(value: Any, *kinds: type) -> bool:
    return value is None or isinstance(value, kinds) and not isinstance(value, bool)


def places_damage(record: IssueRecord) -> str:
    """What is wrong with the places in a record of the gate, empty if a report can use them."""
    for row in record.locations:
        if not isinstance(row, Mapping) or not (_is(row.get("path"), str) and _is(row.get("function"), str)
                                                and _is(row.get("start_line"), int) and _is(row.get("end_line"), int)):
            return "a reported location is damaged"
    for row in record.places:
        if not isinstance(row, Mapping) or not (_is(row.get("path"), str) and _is(row.get("function"), str)
                                                and _is(row.get("line"), int)):
            return "a judged place is damaged"
        origins, state = row.get("from"), row.get("state")
        if not isinstance(origins, (list, tuple)) or not origins or not all(isinstance(each, str) for each in origins):
            return "a judged place doesn't say who named it"
        if not isinstance(state, str) or state not in REACHABILITY_STATES:
            return "a judged place has an unknown state"
    return ""


class _Paths:
    """Gives each file of an issue one spelling, and remembers what is no place in the target."""

    def __init__(self, raw: Iterable[str]) -> None:
        self.any_case = any("\\" in path for path in raw)
        self._spelled: dict[str, str] = {}
        self._outside: set[tuple[str, str, int]] = set()

    def take(self, path: str, line: int = 0, *, counted: bool = True) -> str | None:
        clean = target_path(path)
        if clean is None or line < 0:
            if counted:
                self._outside.add((NEGATIVE if clean else OUTSIDE, clean or path.replace("\\", "/"), line))
            return None
        return self._spelled.setdefault(clean.casefold(), clean) if self.any_case else clean

    def dropped(self) -> tuple[str, ...]:
        count = Counter(reason for reason, _path, _line in self._outside)
        return tuple(f"{number} place{'s' * (number > 1)} of this issue can't be shown ({reason})"
                     for reason, number in sorted(count.items()))


class _Judged(NamedTuple):
    """A place of the gate's record. ``then`` is what its state does to an issue: it goes on, is held or is set aside."""

    place: ShownPlace
    then: str
    position: int


def _finders(record: IssueRecord, paths: _Paths) -> list[ShownPlace]:
    return [ShownPlace(path, start, max(start, row.get("end_line") or 0), row.get("function") or "", FINDER, "", paths.any_case)
            for row in record.locations if row.get("path") for start in (row.get("start_line") or 0,)
            if (path := paths.take(row["path"], start))]


def _lines(record: IssueRecord, paths: _Paths) -> list[tuple[str, int]]:
    """The exact lines that the rating names."""
    found = []
    for item in record.rating.lines:
        path, _colon, line = str(item).rpartition(":")
        if path and line.isdigit() and (known := paths.take(path, counted=False)):
            found.append((known, int(line)))
    return found


def _judged(record: IssueRecord, paths: _Paths, finders: Sequence[ShownPlace], lines: Sequence[tuple[str, int]]) -> list[_Judged]:
    """Every place of the gate's record that has a path in the target."""
    rows = [(path, line, row) for row in record.places if row.get("path") for line in (row.get("line") or 0,)
            if (path := paths.take(row["path"], line))]
    rated = Counter(path for path, _line, row in rows if RATING in row["from"])
    found = []
    for path, line, row in rows:
        origins, then = set(row["from"]), REACHABILITY_STATES[row["state"]]
        end = max([line, *(place.end_line for place in finders if (place.path, place.line) == (path, line))]
                  if FINDER in origins else [line])
        if then != "set_aside" and origins >= {FINDER, RATING}:
            # The gate keeps the finder's line, which is often only the start of the function.
            line = end = next((at for name, at in lines if name == path and (line <= at <= end or rated[path] == 1)), line)
        elif then == "goes_on":
            end = line
        position = next((number for number, each in enumerate(_ORDER) if each <= origins), len(_ORDER))
        note = "" if then == "goes_on" else NOTES[row["state"]]
        found.append(_Judged(ShownPlace(path, line, end, row.get("function") or "", GATE, note, paths.any_case), then, position))
    return sorted(found, key=lambda item: (item.then == "held", item.position))


def _is_rated(key: Span, lines: Iterable[tuple[str, int]]) -> bool:
    """Whether this is about one of the exact lines that the rating names."""
    path, start, end = key
    return end - start < LONG and any(at == path and start - NEAR <= line <= end + NEAR for at, line in lines)


def _rank(key: Span, cited: Citation, finders: Sequence[ShownPlace], lines: Sequence[tuple[str, int]]) -> tuple[Any, ...]:
    path, start, end = key
    if _is_rated(key, lines):
        near = 0
    elif any(place.overlaps(*key) for place in finders) or any(at == path and start <= line <= end for at, line in lines):
        near = 1
    else:
        near = 2
    return near, not cited.judged, cited.kind, -len(cited.cells), key


def _is_wide(place: ShownPlace, others: Iterable[ShownPlace]) -> bool:
    """Whether another place says more exactly where in this long range the issue is."""
    return place.length >= LONG and any(
        other.length < place.length and place.overlaps(*other.span) and not place.covers(*other.span) for other in others)


def places_to_show(record: IssueRecord | None, cited: Cited | None = None) -> ShownPlaces:
    """The places of one issue. ``cited`` are those of its verifiers and judges.

    Without a usable record of the gate the readers keep the finder's places, and ``gaps`` says so.
    """
    if record and (damage := places_damage(record)):
        return ShownPlaces(gaps=(f"{UNREADABLE}: {damage}",))
    rows = [*(record.places if record else ()), *(record.locations if record else ())]
    paths = _Paths([*(row["path"] for row in rows if row.get("path")), *(path for path, _start, _end in cited or ())])
    # The gate resolved its paths in the source, so its spelling counts.
    for row in rows:
        if row.get("path"):
            paths.take(row["path"], counted=False)
    finders, lines = (_finders(record, paths), _lines(record, paths)) if record else ([], [])
    judged = _judged(record, paths, finders, lines) if record else []
    aside = [item.place for item in judged if item.then == "set_aside"]
    open_places = [item.place for item in judged if item.then == "goes_on"] if judged else finders
    if record and record.goes_on and len(aside) == len(judged):
        # It went on for another reason, such as known exploitation, so none of its places is out.
        aside, open_places = [], aside or open_places
    rest = [item.place for item in judged if item.place not in aside] if judged else finders

    def note_at(place: ShownPlace, among: Iterable[ShownPlace]) -> str:
        return next((each.note for each in among if each.note and place.covers(*each.span)), "")

    def function_at(key: Span) -> str:
        known = chain(finders, (item.place for item in judged))
        return next((place.function for place in known if place.function and place.overlaps(*key)), "")

    by_result: dict[VerifierResult, list[ShownPlace]] = {VerifierResult.CONFIRM: [], VerifierResult.UNDECIDED: []}
    known: dict[Span, Citation] = {}
    for (path, start, end), citation in (cited or {}).items():
        if citation.result in by_result and (clean := paths.take(path, start)):
            known.setdefault((clean, start, end), citation)
    for key, citation in sorted(known.items(), key=lambda item: _rank(*item, finders, lines)):
        place = ShownPlace(*key, function_at(key), VERIFIED, "", paths.any_case)
        by_result[citation.result].append(place)
    confirmed = [replace(place, note=note_at(place, (item.place for item in judged))) for place in by_result[VerifierResult.CONFIRM]]
    # Where a verifier could not decide, a place that was set aside stays set aside. Such a place alone doesn't move an issue.
    undecided = [replace(place, note=NOT_CONFIRMED) for place in by_result[VerifierResult.UNDECIDED]
                 if (rest or record and not aside) and not note_at(place, aside)]

    first_open: list[ShownPlace] = []
    if confirmed and not any(_is_rated(place.span, lines) for place in confirmed):
        # A verifier often cites only the start of the function. If the rating and another verifier agree on an exact line
        # that is still open, that is where the reader has to look first.
        unsure = [place.span for place in by_result[VerifierResult.UNDECIDED] if _is_rated(place.span, lines)]
        first_open = [place for place in open_places if not place.note and _is_rated(place.span, lines)
                      and any(place.overlaps(*span) for span in unsure)][:1]

    exact = [*confirmed, *open_places]
    places: list[ShownPlace] = []
    left_out: list[ShownPlace] = []
    for limit, group in ((SHOWN, first_open), (SHOWN_VERIFIED, confirmed), (SHOWN, rest), (SHOWN, undecided)):
        for place in group:
            if _is_wide(place, exact) or any(each.covers(*place.span) for each in (*places, *left_out)):
                continue
            if len(places) < limit:
                places.append(place)
            elif group is rest:
                left_out.append(place)
    # A verifier's own place is shown with the gate's note, so it isn't listed as set aside as well.
    ruled_out = tuple(place for place in aside if not any(each.source == VERIFIED and each.covers(*place.span) for each in places))
    first = None
    if finders and places and not any((place.path, place.line) == places[0].span[:2] for place in finders):
        first = replace(finders[0], note=note_at(finders[0], aside))
    return ShownPlaces(tuple(places), first, ruled_out, len(left_out), paths.dropped())


def _all(records: Iterable[IssueRecord], citations: Citations, unassigned: Iterable[str],
         damaged: Iterable[str]) -> PlacesByClaim:
    claims = {record.issue_id: record for record in records if not record.is_lead}
    lost = {claim_id: ShownPlaces(gaps=(f"{UNREADABLE}: its row in the gate's records is damaged",))
            for claim_id in damaged if claim_id not in claims}
    found = {}
    for claim_id in dict.fromkeys(chain(claims, citations.by_claim, citations.gaps)):
        if claim_id and claim_id not in lost:
            shown = places_to_show(claims.get(claim_id), citations.by_claim.get(claim_id))
            more = tuple(f"{text[0].upper()}{text[1:]}" for text in citations.gaps.get(claim_id, ()))
            found[claim_id] = replace(shown, gaps=shown.gaps + more) if more else shown
    return PlacesByClaim(found | lost, [*unassigned, *citations.gaps.get("", ())])


def _gathered(read: Callable[[Callable[[str, str], None]], Iterable[IssueRecord]],
              cite: Callable[[Citations], None]) -> PlacesByClaim:
    """The places of the records that ``read`` gives. Damaged content becomes a gap, a fault of the machine is raised."""
    unassigned: list[str] = []
    damaged: list[str] = []

    def lost(where: str, issue_id: str) -> None:
        damaged.append(issue_id) if issue_id else unassigned.append(f"{where} of the issue gate is damaged")

    try:
        records = list(read(lost))
    except OSError as exc:
        raise_machine_fault(exc)
        return PlacesByClaim(unassigned=["the records of the issue gate can't be read, the reported places are shown"])
    if not any(record.places for record in records):
        return PlacesByClaim(unassigned=[*unassigned, *(f"{UNREADABLE} ({claim_id})" for claim_id in damaged)])
    citations = Citations()
    cite(citations)
    return _all(records, citations, unassigned, damaged)


def shown_places(source: Any) -> PlacesByClaim:
    """The places of every claim of the accepted review of ``source``, a job context or a run root.

    Empty for a run whose gate recorded no places: its reports stay as they were.
    """
    from appsec_review.jobs.artifacts import CLAIM_LEDGER, INDEPENDENT_CLUB_VERIFICATION

    def cite(citations: Citations) -> None:
        if ledger := artifact_files(source, CLAIM_LEDGER).get("projection.json"):
            projection: Any = None
            try:
                projection = read_document(ledger, ("claims",))
            except (ValueError, OSError) as exc:
                raise_machine_fault(exc)
            citations.read_ledger(projection, ledger.parents[2])
        citations.read_club(artifact_files(source, INDEPENDENT_CLUB_VERIFICATION))

    return _gathered(lambda lost: gate_records(source, damaged=lost), cite)


def shown_places_so_far(attempts: Sequence[Path], projection: Any) -> PlacesByClaim:
    """The same for trackers, which also read a review that is still running.

    ``attempts`` are the review's, then the club's; ``projection`` is the review's ledger, None if there is none or it can't be read. The records that the review merged replace the rows of both.
    """
    merged = [path for root in attempts[:1] if (path := Path(root) / "out" / "issue_gate" / RECORDS_FILE).is_file()]

    def cite(citations: Citations) -> None:
        if projection is not None or (Path(attempts[0]) / "out" / "claim_ledger" / "projection.json").is_file():
            citations.read_ledger(projection, Path(attempts[0]))
        for root in attempts:
            out = Path(root) / "out" / "independent_club_verification"
            if (out / "promoted" / "relations").is_dir():
                citations.read_club({path.relative_to(out).as_posix(): path for name in (
                    "promoted/relations/*.json", "cells/*/attempt-*.json") for path in out.glob(name)})
                break

    return _gathered(lambda lost: read_records(merged[0], damaged=lost) if merged else rows_so_far(attempts, damaged=lost), cite)


def dicts_to_show(shown: ShownPlaces, reported: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """``reported`` locations (``path``, ``start_line``, ``end_line``) with the shown places first and without the ruled-out ones."""
    def keep(row: Mapping[str, Any]) -> bool:
        return _adds(shown, str(row.get("path")), int(row.get("start_line") or row.get("line") or 0), int(row.get("end_line") or 0))

    return [place.location for place in shown.places] + [dict(row) for row in reported if keep(row)]


def locators_to_show(shown: ShownPlaces, reported: Iterable[str]) -> list[str]:
    """The same for ``path:line`` texts. A file without a line is left out if a shown place is in it."""
    found = [place.at for place in shown.places]
    for text in reported:
        match = _PLACE.match(text)
        if match is None:
            keep = not any(place.in_file(text) for place in shown.places) and not _is_dropped(shown, text)
        else:
            keep = _adds(shown, match["path"], int(match["start"]), int(match["end"] or match["start"]))
        if keep and text not in found:
            found.append(text)
    return found


def symbols_to_show(shown: ShownPlaces, reported: Iterable[str]) -> list[str]:
    """The functions of the shown places, then the other reported ones except those of the places that were ruled out."""
    names = list(dict.fromkeys(place.function for place in shown.places if place.function))
    known = {_leaf(name) for name in names}
    out = {_leaf(place.function) for place in shown.ruled_out if place.function} if shown.places else set()
    return names + [name for name in reported if _leaf(name) not in known | out]


def excerpt_order(shown: ShownPlaces, locators: Iterable[str]) -> int:
    """How soon to show the source at ``locators``: the first shown place at once, places that were ruled out last."""
    found = [(match["path"], int(match["start"]), int(match["end"] or match["start"]))
             for match in map(_PLACE.match, locators) if match]
    if shown.places and any(shown.places[0].overlaps(*each) for each in found):
        return 0
    return 2 if found and all(shown.ruled_out_at(path, start) for path, start, _ in found) else 1


def row_fields(shown: ShownPlaces) -> dict[str, list[str]]:
    """What a tracker row says next to its locations. ``other_locations`` are the places it doesn't show as the issue's own."""
    others = ([shown.first_reported_at] if shown.first_reported_at else []) + list(shown.ruled_out)
    return {"location_remarks": shown.remarks(), "other_locations": list(dict.fromkeys(place.at for place in others))}


def _leaf(name: str) -> str:
    return name.split("(", 1)[0].rsplit("::", 1)[-1].strip() or name


def _is_dropped(shown: ShownPlaces, path: str) -> bool:
    """Whether the remarks already say that a place outside the target isn't shown."""
    return bool(shown.places and shown.dropped) and target_path(path) is None


def _adds(shown: ShownPlaces, path: str, start: int, end: int) -> bool:
    """Whether a reported place says something that the shown ones don't, and wasn't set aside."""
    return not (shown.ruled_out_at(path, start) or _is_dropped(shown, path) or any(
        place.covers(path, start, end) for place in shown.places))
