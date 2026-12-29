"""Callers that are only possible, in the reason of an answer.

A caller found through a base class or a pointer, or above such a call, may never run the asked function, and another
one may. A check in it therefore settles nothing. A citation of such a caller is refused where citations are checked,
but its source also travels as plain lines without an identity, and an answer can simply name it. This finds the callers
of a question that nothing establishes and that its rationale names, by their name or by their place.

When in doubt a caller counts as named: that leaves a question undecided, the other mistake would pass a control.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
import re
from typing import Any, NamedTuple

from . import call_context as calls, side_context

_MAX_NAMED = 3
_CALLED = re.compile(r"(?P<path>[^\n]+?):(?P<line>\d+)(?: (?P<name>[^\n:]+))?:(?: |$)")
_UNPLACED = re.compile(r"(?P<name>[^\n]+?): (?:calls the next one|hands the input back)")
_LINES = r"\d+(?:\s*(?:-|\u2013|to)\s*\d+)?"
_PLACE = re.compile(r"(?P<path>[\w./\\+-]+\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|inl|ipp|inc|m|mm)\b)|"
                    rf"(?:\blines?\s*|:|\bL)(?P<lines>{_LINES}(?:\s*(?:,|and|&)\s*{_LINES})*)", re.IGNORECASE)


class Caller(NamedTuple):
    names: tuple[str, ...]  # as given; a lambda also goes by the function it is in
    path: str
    lines: tuple[int, int] | None  # of the function, or only the line of its call
    established: bool


def only_possible(context: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]],
                  primaries: Iterable[str], rationale: str, *, bound: Iterable[str] = ()) -> list[str]:
    """The callers of these questions that the rationale names although no established link to them is known.

    ``bound`` holds the cited records in whose source a plain call of the asked function by its name was found.
    """
    primaries = set(primaries)
    found = list(_callers(context, records, primaries, set(bound)))
    sure = [caller for caller in found if caller.established]
    known = {(calls._spelling(caller.path), _short(name)) for caller in sure for name in caller.names}
    possible = {caller: None for caller in found if not caller.established and not any(
        (calls._spelling(caller.path), _short(name)) in known for name in caller.names)}
    asked = [Caller((record["source_subject"]["name"],), locator["path"], tuple(locator["lines"]), True)
             for identity in sorted(primaries) if (record := records.get(identity)) and "source_subject" in record
             and "lines" in (locator := record["reference"]["locator"])]
    if not possible or not asked:
        return []
    others = [*asked, *sure, *_called(context, records, primaries)]
    places = _places(rationale, asked[0].path, {caller.path for caller in (*possible, *others) if caller.path})
    said: dict[str, None] = {}
    for caller in possible:
        if any(_says(rationale, name, others) for name in caller.names) or _points_at(places, caller, others):
            where = f"{caller.path}:{caller.lines[0]}" if caller.lines else caller.path
            said[f"{caller.names[0]}{where and ' at '}{where}"] = None
    return list(said)


def gap(named: list[str]) -> str:
    return ("the rationale rests on a caller that is only possible, and nothing establishes that it runs the asked "
            f"function: {_some(named)}")


def limitation(named: list[str]) -> str:
    return f"a way through a caller that is only possible is not established: {_some(named)}"


def _some(named: list[str]) -> str:
    return "; ".join(named[:_MAX_NAMED]) + (f" and {len(named) - _MAX_NAMED} more" if len(named) > _MAX_NAMED else "")


def _callers(context: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]], primaries: set[str],
             bound: set[str]) -> Iterable[Caller]:
    for link in context.get("links", ()):
        if link["relation"] == "caller" and link["primary_evidence_id"] in primaries and (
                record := records.get(link["evidence_id"])):
            by_name = link["evidence_id"] in bound and not {"call", "toward"} & link.keys()
            locator = record["reference"]["locator"]
            yield Caller((record["source_subject"]["name"],), locator["path"], tuple(locator["lines"]),
                         link["match"] == "exact" or by_name)
    for entry in side_context.of_questions(context.get("context", ()), primaries):
        if entry["kind"] == side_context.CALL and entry["relation"] == "caller":
            yield Caller((entry["name"],), entry["path"], tuple(entry["lines"]), entry["match"] == "exact")
        elif entry["kind"] == calls.SITES:
            for line in entry["text"].split("\n"):
                if caller := _listed(line, not _is_possible(line)):
                    yield caller
        elif entry["kind"] == calls.ROUTE:
            established = True
            for line in reversed(entry["text"].split("\n")):  # What is above a possible step is only possible too.
                established = established and not _is_possible(line) and ": hands the input back" not in line
                if caller := _listed(line, established):
                    yield caller


def _called(context: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]], primaries: set[str]) -> Iterable[Caller]:
    """What the asked function calls: its name can be the same as that of a caller."""
    for link in context.get("links", ()):
        if link["relation"] == "callee" and link["primary_evidence_id"] in primaries and (
                record := records.get(link["evidence_id"])):
            locator = record["reference"]["locator"]
            yield Caller((record["source_subject"]["name"],), locator["path"], tuple(locator["lines"]), True)
    for entry in side_context.of_questions(context.get("context", ()), primaries):
        if entry["kind"] == side_context.CALL and entry["relation"] == "callee":
            yield Caller((entry["name"],), entry["path"], tuple(entry["lines"]), True)


def _listed(line: str, established: bool) -> Caller | None:
    """The calling function of one line of a list of calls or of a way of the input."""
    if found := _UNPLACED.match(line):
        return Caller((found["name"],), "", None, established)
    if (found := _CALLED.match(line)) is None:
        return None
    at = int(found["line"])
    return Caller(tuple((found["name"] or "").split(" in ")), found["path"], (at, at), established)


def _is_possible(line: str) -> bool:
    return calls.POSSIBLE_LINE.search(line) is not None


def _short(name: str) -> str:
    return calls._short(name)


def _says(text: str, name: str, others: Iterable[Caller]) -> bool:
    """If the text has this name. One that the asked function or another shown one shares counts only with its class.

    A constructor is called like its class, so the class before ``::`` and a file of that name don't count.
    """
    short = _short(name)
    if not short:
        return False
    same = [other for caller in others for other in caller.names if _short(other) == short]
    pattern = rf"(?<![\w~])((?:[\w~]+::)*){re.escape(short)}(?!\w|::)"
    text = _PLACE.sub(lambda token: " " if token["path"] else token[0], text)
    if not same:
        return re.search(pattern, text) is not None
    owner = _owner(name)
    for found in re.finditer(pattern, text):
        said = found[1].removesuffix("::")
        if said and not any(f"::{_owner(other)}".endswith(f"::{said}") for other in same) and (
                not owner or f"::{owner}".endswith(f"::{said}")):
            return True
    return False


def _owner(name: str) -> str:
    return name.partition("(")[0].rpartition("::")[0]


def _places(text: str, own: str, known: Iterable[str]) -> set[tuple[str, tuple[int, int] | None]]:
    """The files and lines that a text names. Lines belong to the file named before them and to the one named directly
    after them; without either, to that of the asked function."""
    known = [f"/{calls._spelling(path)}" for path in known]
    found: set[tuple[str, tuple[int, int] | None]] = set()
    path, waiting = calls._spelling(own), []
    for token in _PLACE.finditer(text):
        if token["path"]:
            said = calls._spelling(token["path"]).removeprefix("./")
            if "/" in said or any(item.endswith(f"/{said}") for item in known):  # Else it can be a member such as ``x.c``.
                path = said
                found.update({(path, None), *((path, lines) for lines in waiting)})
            waiting = []
            continue
        waiting = []
        for part in re.findall(_LINES, token["lines"]):
            first, *last = (int(number) for number in re.findall(r"\d+", part))
            waiting.append((first, last[0] if last else first))
            found.add((path, waiting[-1]))
    return found


def _points_at(places: Iterable[tuple[str, tuple[int, int] | None]], caller: Caller, others: Iterable[Caller]) -> bool:
    if not caller.path:
        return False
    beside = [other.lines for other in others if other.lines and calls._spelling(other.path) == calls._spelling(caller.path)]
    for path, lines in places:
        if not f"/{calls._spelling(caller.path)}".endswith(f"/{path}"):
            continue
        if lines is None:
            if not beside:
                return True
        elif caller.lines and _overlap(lines, caller.lines) and not any(_overlap(lines, other) for other in beside):
            return True
    return False


def _overlap(one: tuple[int, int], other: tuple[int, int]) -> bool:
    return one[0] <= other[1] and other[0] <= one[1]
