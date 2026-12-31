"""Which places of an issue the reports and trackers show, and in which order.

The finder may name the wrong function. So the place that a verifier or a judge cited itself comes first, then the places
that the issue gate judged and didn't rule out. The finder's place is kept as "first reported at" when it is another
one. A place that the gate ruled out for the issue is listed apart with the reason, and its text never says that anything is
wrong there. A run whose gate recorded no places has nothing here, and its reports show the finder's places.
``docs/architecture/filtered-issue-stream.md`` describes the places.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from itertools import chain
from pathlib import Path
from typing import Any, NamedTuple

from appsec_review.storage.rows import read_document

from .issue_gate import EVIDENCE, FINDER, RATING
from .issue_stream import (
    REACHABILITY_STATES, RECORDS_FILE, IssueRecord, artifact_files, gate_records, read_records, rows_so_far,
)
from .models import Role
from .verifier_pair import _LOCATED

_PLACE = re.compile(r"^(?P<path>.+?):(?P<start>\d+)(?:-(?P<end>\d+))?(?:#.*)?$")

VERIFIED, GATE = "verified", "gate"
#: How many places are shown, and how many of them only because they were verified.
SHOWN, SHOWN_VERIFIED = 4, 3
#: A verified place is at a line of the rating if it is this close to it and shorter than ``LONG``.
NEAR, LONG = 3, 60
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
_WHOLE_FILES = frozenset({"source_file", "review_context_file", "tool_observation"})
_EXACT_KINDS = frozenset({"sink_site", "call_site", "range_fact", "guard_fact"})
_ORDER = ({FINDER, RATING}, {RATING}, {FINDER}, {EVIDENCE})


@dataclass(frozen=True, slots=True)
class ShownPlace:
    """A place in the source. ``line`` is 0 if only the file is known. ``note`` says why the gate ruled the place out."""

    path: str
    line: int = 0
    end_line: int = 0
    function: str = ""
    source: str = GATE
    note: str = ""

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

    def overlaps(self, path: str, start: int, end: int) -> bool:
        return self.path == path and self.line <= max(start, end) and start <= max(self.line, self.end_line)


@dataclass(frozen=True, slots=True)
class ShownPlaces:
    """``places`` is empty if the gate ruled out every place. The reader then keeps the finder's, with the notes of ``ruled_out``."""

    places: tuple[ShownPlace, ...] = ()
    first_reported_at: ShownPlace | None = None
    ruled_out: tuple[ShownPlace, ...] = ()

    def ruled_out_at(self, path: str, line: int) -> bool:
        """Whether this place was ruled out while others weren't."""
        return bool(self.places) and any(place.overlaps(path, line, line) for place in self.ruled_out)

    def remarks(self) -> list[str]:
        """What a reader has to know next to the places: where the issue was first reported and what was set aside, and why."""
        found = [f"{place.at}: {place.note}." for place in self.places if place.note]
        first = self.first_reported_at
        if first:
            found.append(f"{FIRST_REPORTED} {first.at}." + (f" {SET_ASIDE}: {first.note}." if first.note else ""))
        return found + [f"{SET_ASIDE}: {place.text}." for place in self.ruled_out
                        if not (first and first.note and place.overlaps(first.path, first.line, first.end_line))]

    def view(self) -> dict[str, Any]:
        return {"places": [asdict(place) for place in self.places],
                "first_reported_at": asdict(self.first_reported_at) if self.first_reported_at else None,
                "ruled_out": [asdict(place) for place in self.ruled_out]}

    @classmethod
    def from_view(cls, row: Mapping[str, Any]) -> ShownPlaces:
        first = row["first_reported_at"]
        return cls(tuple(ShownPlace(**place) for place in row["places"]), ShownPlace(**first) if first else None,
                   tuple(ShownPlace(**place) for place in row["ruled_out"]))


class _Cited(NamedTuple):
    """A place that a verifier or judge cited: the best kind of entity there, whether a judge did, and which verifiers."""

    kind: int
    judged: bool
    cells: frozenset[str]


Cited = Mapping[tuple[str, int, int], _Cited]


def cited_places(relations: Iterable[Mapping[str, Any]], verifiers: Collection[str] | None) -> Cited:
    """The places of the defect that verifiers (``verifiers`` are their cells, None for all) or a judge cited.

    A finder's citation doesn't count, nor does one of a whole file.
    """
    found: dict[tuple[str, int, int], _Cited] = {}
    for row in relations:
        judged = row.get("provenance") == Role.ADJUDICATION_JUDGE
        cell = str(row.get("producing_cell_id") or "")
        if (row.get("predicate") != "affected_construct" or row.get("kind") != "supports"
                or row.get("entity_kind") in _WHOLE_FILES or not (judged or verifiers is None or cell in verifiers)):
            continue
        match = _LOCATED.match(str(row.get("locator") or ""))
        if match is None:
            continue
        key = match["path"], int(match["start"]), int(match["end"])
        kind = 0 if row["entity_kind"] in _EXACT_KINDS else 1 if row["entity_kind"] == "ast_node" else 2
        known = found.get(key, _Cited(kind, False, frozenset()))
        found[key] = _Cited(min(kind, known.kind), judged or known.judged, known.cells if judged else known.cells | {cell})
    return found


def _lines(record: IssueRecord) -> list[tuple[str, int]]:
    """The exact lines that the rating names."""
    found = []
    for item in record.rating.lines:
        path, _colon, line = str(item).rpartition(":")
        if path and line.isdigit():
            found.append((path, int(line)))
    return found


def _finders(record: IssueRecord) -> list[ShownPlace]:
    return [ShownPlace(str(row["path"]), start, max(start, int(row.get("end_line") or 0)), str(row.get("function") or ""), FINDER)
            for row in record.locations if row.get("path") for start in (int(row.get("start_line") or 0),)]


def _rank(key: tuple[str, int, int], cited: _Cited, finders: Sequence[ShownPlace],
          lines: Sequence[tuple[str, int]]) -> tuple[Any, ...]:
    path, start, end = key
    if end - start < LONG and any(at == path and start - NEAR <= line <= end + NEAR for at, line in lines):
        near = 0
    elif any(place.overlaps(*key) for place in finders) or any(at == path and start <= line <= end for at, line in lines):
        near = 1
    else:
        near = 2
    return near, not cited.judged, cited.kind, -len(cited.cells), key


def _judged(record: IssueRecord, finders: Sequence[ShownPlace]) -> list[tuple[ShownPlace, bool, int]]:
    """Every place of the gate's record that has a path: the place, whether it is ruled out, and its position."""
    lines = _lines(record)
    rated = [str(row["path"]) for row in record.places if RATING in row["from"] and row.get("path")]
    found = []
    for row in record.places:
        if not row.get("path"):
            continue
        path, line, origins = str(row["path"]), int(row.get("line") or 0), set(row["from"])
        end = max([line, *(place.end_line for place in finders if (place.path, place.line) == (path, line))]
                  if FINDER in origins else [line])
        first = line
        if origins >= {FINDER, RATING}:
            # The gate keeps the finder's line, which is often only the start of the function.
            inside = [at for name, at in lines if name == path and (line <= at <= end or rated.count(path) == 1)]
            first = inside[0] if inside else line
        note = "" if REACHABILITY_STATES[row["state"]] == "goes_on" else NOTES[row["state"]]
        position = next((number for number, each in enumerate(_ORDER) if each <= origins), len(_ORDER))
        found.append((ShownPlace(path, line if note else first, end if note else first, str(row.get("function") or ""), GATE, note),
                      bool(note), position))
    return found


def places_to_show(record: IssueRecord | None, cited: Cited | None = None) -> ShownPlaces:
    """The places of one issue. ``cited`` are those of its verifiers and judges."""
    finders = _finders(record) if record else []
    lines = _lines(record) if record else []
    judged = _judged(record, finders) if record else []
    if record and record.goes_on and judged and all(ruled_out for _place, ruled_out, _position in judged):
        # It went on for another reason, such as known exploitation, so none of its places is out. The notes stay.
        ruled_out, open_places = [], judged
    else:
        ruled_out = [place for place, out, _position in judged if out]
        open_places = [item for item in judged if not item[1]]

    def note_at(key: tuple[str, int, int]) -> str:
        return next((place.note for place, out, _position in judged if out and place.overlaps(*key)), "")

    def function_at(key: tuple[str, int, int]) -> str:
        known = chain(finders, (place for place, _out, _position in judged))
        return next((place.function for place in known if place.function and place.overlaps(*key)), "")

    verified = [ShownPlace(*key, function_at(key), VERIFIED, note_at(key)) for key, _cited in
                sorted((cited or {}).items(), key=lambda item: _rank(*item, finders, lines))]
    places: list[ShownPlace] = []
    # Without a judged place the finder's are all there is. If each one was ruled out, the reader has to say so.
    rest = [place for place, _out, _position in sorted(open_places, key=lambda item: item[2])] if judged else finders
    for limit, group in ((SHOWN_VERIFIED, verified), (SHOWN, rest)):
        for place in group:
            if len(places) < limit and not any(place.overlaps(each.path, each.line, each.end_line) for each in places):
                places.append(place)
    # A verifier's own place is shown with the gate's note, so it isn't listed as set aside as well.
    ruled_out = [place for place in ruled_out if not any(
        each.source == VERIFIED and place.overlaps(each.path, each.line, each.end_line) for each in places)]
    first = None
    if finders and places and not any(place.overlaps(places[0].path, places[0].line, places[0].end_line) for place in finders):
        first = replace(finders[0], note=note_at((finders[0].path, finders[0].line, finders[0].end_line)))
    return ShownPlaces(tuple(places), first, tuple(ruled_out))


def _all(records: Iterable[IssueRecord], projection: Mapping[str, Any] | None,
         club: Mapping[str, Iterable[Mapping[str, Any]]]) -> dict[str, ShownPlaces]:
    claims = {record.issue_id: record for record in records if not record.is_lead}
    relations = (projection or {}).get("relations") or {}
    verifiers = {cell for cell, rows in ((projection or {}).get("cells") or {}).items()
                 if any(row.get("role") == Role.INDEPENDENT_VERIFIER for row in rows)}
    return {claim_id: places_to_show(claims.get(claim_id), {
                **cited_places(relations.get(claim_id) or (), verifiers), **cited_places(club.get(claim_id) or (), None)})
            for claim_id in dict.fromkeys(chain(claims, relations, club))}


def _club_relations(files: Mapping[str, Path]) -> dict[str, list[Mapping[str, Any]]]:
    """What the club's verifiers cited for the findings that it added. Nobody else's citations are in these files."""
    found: dict[str, list[Mapping[str, Any]]] = {}
    for name, path in sorted(files.items()):
        if name.startswith("promoted/relations/") and name.endswith(".json"):
            document = json.loads(path.read_bytes())
            found.setdefault(str(document["claim_id"]), []).extend(document["relations"])
    return found


def shown_places(source: Any) -> dict[str, ShownPlaces]:
    """The places of every claim of the accepted review of ``source``, a job context or a run root.

    Empty for a run whose gate recorded no places: its reports stay as they were.
    """
    from appsec_review.jobs.artifacts import CLAIM_LEDGER, INDEPENDENT_CLUB_VERIFICATION

    if not any(record.places for record in gate_records(source)):
        return {}
    ledger = artifact_files(source, CLAIM_LEDGER).get("projection.json")
    return _all(gate_records(source), read_document(ledger, ("claims",)) if ledger else None,
                _club_relations(artifact_files(source, INDEPENDENT_CLUB_VERIFICATION)))


def shown_places_so_far(attempts: Sequence[Path], projection: Mapping[str, Any] | None) -> dict[str, ShownPlaces]:
    """The same for trackers, which also read a review that is still running.

    ``attempts`` are the review's, then the club's. The records that the review merged replace the rows of both.
    """
    merged = [path for root in attempts[:1] if (path := Path(root) / "out" / "issue_gate" / RECORDS_FILE).is_file()]
    records = list(read_records(merged[0]) if merged else rows_so_far(attempts))
    if not any(record.places for record in records):
        return {}
    club: dict[str, list[Mapping[str, Any]]] = {}
    for root in attempts:
        out = Path(root) / "out" / "independent_club_verification"
        if (out / "promoted" / "relations").is_dir():
            club = _club_relations({path.relative_to(out).as_posix(): path for path in out.glob("promoted/relations/*.json")})
            break
    return _all(records, projection, club)


def dicts_to_show(shown: ShownPlaces, reported: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """``reported`` locations (``path``, ``start_line``, ``end_line``) with the shown places first and without the ruled-out ones."""
    def keep(row: Mapping[str, Any]) -> bool:
        path, start = str(row.get("path")), _start(row)
        return not shown.ruled_out_at(path, start) and not any(
            place.overlaps(path, start, int(row.get("end_line") or 0)) for place in shown.places)

    return [place.location for place in shown.places] + [dict(row) for row in reported if keep(row)]


def locators_to_show(shown: ShownPlaces, reported: Iterable[str]) -> list[str]:
    """The same for ``path:line`` texts. A file without a line is left out if a shown place is in it."""
    found = [place.at for place in shown.places]
    files = {place.path for place in shown.places}
    for text in reported:
        match = _PLACE.match(text)
        if match is None:
            keep = text not in files
        else:
            start = int(match["start"])
            keep = not shown.ruled_out_at(match["path"], start) and not any(
                place.overlaps(match["path"], start, int(match["end"] or start)) for place in shown.places)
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


def _start(row: Mapping[str, Any]) -> int:
    return int(row.get("start_line") or row.get("line") or 0)
