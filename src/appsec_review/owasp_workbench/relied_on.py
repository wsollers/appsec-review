"""Callers and called functions that are only possible, in the reason of an answer.

A caller found through a base class or a pointer, or above such a call, may never run the asked function, and another
one may. A check in it therefore settles nothing. A citation of such a caller is refused where citations are checked,
but its source also travels as plain lines without an identity, and an answer can simply name it. This finds the callers
of a question that nothing establishes and that its rationale names, by their name or by their place. The same holds for a
function that the asked one only possibly calls: another one may run in its place.

When in doubt a function counts as named: that leaves a question undecided, the other mistake would pass a control.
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
_PLACE = re.compile(r"(?P<path>[\w./\\+-]+\.(?:c\+\+|h\+\+|c|cc|cpp|cxx|h|hh|hpp|hxx|inl|ipp|tpp|txx|inc|m|mm)(?!\w))|"
                    rf"(?:\blines?\s*|:|\bL)(?P<lines>{_LINES}(?:\s*(?:,|and|&)\s*{_LINES})*)", re.IGNORECASE)
# Words that speak of callers without naming one; a class or namespace called so is a name.
_OF_CALLERS = re.compile(r"(?<!\w)(?<!::)(?:callers?|call(?:ing)?[\s_-]*(?:sites?|paths?|chains?)|upstream|dispatchers?|"
                         r"input[\s_-]*routes?|(?:called|invoked)\s+(?:by|from)|calling\s+(?:code|functions?|methods?))"
                         r"(?!\w|::)", re.IGNORECASE)
_CALLER_NAMED = re.compile(r"\b(?:[Cc]allers?|(?:called|invoked)\s+(?:by|from))[\s`'\"]+(?:(?:the|an?)[\s`'\"]+)?"
                           r"(~?\w+)(?!\w|::)")


class Caller(NamedTuple):
    names: tuple[str, ...]  # as given; a lambda also goes by the function it is in
    path: str
    lines: tuple[int, int] | None  # of the function, or only the line of its call
    established: bool


class Callers(NamedTuple):
    asked: list[Caller]
    established: list[Caller]
    possible: list[Caller]  # without those that an established call also has
    called: list[Caller]  # what the asked function calls: its name can be the same as that of a caller
    maybe_called: list[Caller]  # called functions that no established call leads to


def callers(context: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]], primaries: Iterable[str],
            *, bound: Iterable[str] = (), reached: Iterable[Mapping[str, Any]] = ()) -> Callers:
    """The known callers of these questions.

    ``bound`` holds the cited records in whose source a plain call of the asked function by its name was found, ``reached``
    what established calls lead to from the asked function.
    """
    primaries = set(primaries)
    found = list(_callers(context, records, primaries, set(bound)))
    called = list(_called(context, records, primaries, reached))
    sure = [caller for caller in found if caller.established]
    asked = [Caller((record["source_subject"]["name"],), locator["path"], tuple(locator["lines"]), True)
             for identity in sorted(primaries) if (record := records.get(identity)) and "source_subject" in record
             and "lines" in (locator := record["reference"]["locator"])]
    return Callers(asked, sure, _not_among(sure, found), called,
                   _not_among([item for item in called if item.established], called))


def only_possible(known: Callers, rationale: str) -> list[str]:
    """The callers that the rationale names although no established call from them is known."""
    if not known.possible or not known.asked:
        return []
    others = [*known.asked, *known.established, *known.called]
    places = _places(rationale, known.asked[0].path, {caller.path for caller in (*known.possible, *others) if caller.path})
    as_callers = {found[1] for found in _CALLER_NAMED.finditer(rationale)} - {
        _short(name) for caller in known.established for name in caller.names}
    said: dict[str, None] = {}
    for caller in known.possible:
        if any(_says(rationale, name, others) or _short(name) in as_callers for name in caller.names) \
                or _points_at(places, caller, others):
            said[_placed(caller)] = None
    return list(said)


def only_possibly_called(known: Callers, rationale: str) -> list[str]:
    """The called functions that the rationale names although no established call to them is known."""
    if not known.maybe_called or not known.asked:
        return []
    others = [*known.asked, *known.established, *known.possible, *(item for item in known.called if item.established)]
    places = _places(rationale, known.asked[0].path, {item.path for item in (*known.maybe_called, *others) if item.path})
    return list(dict.fromkeys(_placed(item) for item in known.maybe_called if any(
        _says(rationale, name, others) if not _constructs(name) else _says_constructor(rationale, name)
        for name in item.names) or _points_at(places, item, others)))


def _constructs(name: str) -> bool:
    return _short(_owner(name)) == _short(name)


def _says_constructor(text: str, name: str) -> bool:
    """A constructor is called like its class, and a rationale that names the class mostly speaks of the type."""
    short = re.escape(_short(name))
    return re.search(rf"(?<![\w~]){short}(?:::{short}(?!\w|::)|[`'\"]*\s+constructor\b)|"
                     rf"\bconstructor\s+(?:of|for)\s+(?:(?:the|an?)\s+)?[`'\"]*(?:[\w~]+::)*{short}(?!\w|::)", text) is not None


def of_callers(known: Callers, rationale: str) -> str | None:
    """The word with which a rationale speaks of callers, if every known caller is only possible."""
    if known.established or not known.possible:
        return None
    found = _OF_CALLERS.search(_without_files(rationale))
    return " ".join(found[0].split()) if found else None


def _placed(item: Caller) -> str:
    where = f"{item.path}:{item.lines[0]}" if item.lines else item.path
    return f"{item.names[0]}{where and ' at '}{where}"


def _not_among(sure: list[Caller], found: list[Caller]) -> list[Caller]:
    return list(dict.fromkeys(
        item for item in found if not item.established and not any(_same(item, other, found) for other in sure)))


def called_gap(named: list[str]) -> str:
    return ("the rationale rests on a called function that is only possible, and nothing establishes that the asked "
            f"function runs it: {_some(named)}")


def called_limitation(named: list[str]) -> str:
    return f"a call that is only possible is not established: {_some(named)}"


def gap(named: list[str]) -> str:
    return ("the rationale rests on a caller that is only possible, and nothing establishes that it runs the asked "
            f"function: {_some(named)}")


def unnamed_gap(word: str) -> str:
    return (f"the rationale speaks of callers (\"{word}\"), and every known caller is only possible: nothing establishes "
            "that one of them runs the asked function")


def limitation(named: list[str]) -> str:
    return f"a way through a caller that is only possible is not established: {_some(named)}"


def _some(named: list[str]) -> str:
    return "; ".join(named[:_MAX_NAMED]) + (f" and {len(named) - _MAX_NAMED} more" if len(named) > _MAX_NAMED else "")


def _same(one: Caller, other: Caller, found: Iterable[Caller]) -> bool:
    """If both are one function. Two functions of a file can share the name without the class, so the lines decide: those
    of the functions, or two calls within one of them. Without lines it is the name with its class."""
    if calls._spelling(one.path) != calls._spelling(other.path) or not (
            shared := {_short(name) for name in one.names} & {_short(name) for name in other.names}):
        return False
    if not one.lines or not other.lines:
        return bool({name.partition("(")[0] for name in one.names} & {name.partition("(")[0] for name in other.names})
    return _overlap(one.lines, other.lines) or any(
        caller.lines and calls._spelling(caller.path) == calls._spelling(one.path)
        and shared & {_short(name) for name in caller.names}
        and _overlap(caller.lines, one.lines) and _overlap(caller.lines, other.lines) for caller in found)


def _callers(context: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]], primaries: set[str],
             bound: set[str]) -> Iterable[Caller]:
    for link in context.get("links", ()):
        if link["relation"] == "caller" and link["primary_evidence_id"] in primaries and (
                record := records.get(link["evidence_id"])):
            by_name = link["evidence_id"] in bound and not calls.is_indirect(link)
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


def _called(context: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]], primaries: set[str],
            reached: Iterable[Mapping[str, Any]]) -> Iterable[Caller]:
    for item in reached:
        yield Caller((item["name"],), item["path"], tuple(item["lines"]), True)
    for link in context.get("links", ()):
        if link["relation"] == "callee" and link["primary_evidence_id"] in primaries and (
                record := records.get(link["evidence_id"])):
            locator = record["reference"]["locator"]
            yield Caller((record["source_subject"]["name"],), locator["path"], tuple(locator["lines"]),
                         link["match"] == "exact")
    for entry in side_context.of_questions(context.get("context", ()), primaries):
        if entry["kind"] == side_context.CALL and entry["relation"] == "callee":
            yield Caller((entry["name"],), entry["path"], tuple(entry["lines"]), entry["match"] == "exact")
        elif entry["kind"] == calls.OPEN:
            for name in _listed_behind(entry["text"]):
                yield Caller((name,), "", None, False)


def _listed_behind(text: str) -> Iterable[str]:
    """The functions named for calls that can run more functions than are sent, without their parameters."""
    for line in text.split("\n"):
        names, before = line.partition(" such as ")[2], None
        while names != before:
            before, names = names, re.sub(r"\([^()]*\)|<[^<>]*>", "", names)
        yield from re.findall(r"~?\w+(?:::~?\w+)*", " ".join(part.split(" ")[0] for part in names.split(", ")))


def _listed(line: str, established: bool) -> Caller | None:
    """The calling function of one line of a list of calls or of a way of the input."""
    if found := _UNPLACED.match(line):
        return Caller((found["name"],), "", None, established)
    if (found := _CALLED.match(line)) is None:
        return None
    at = int(found["line"])
    return Caller(tuple((found["name"] or "").split(" in ")), found["path"], (at, at), established)


def _is_possible(line: str) -> bool:
    return calls.listed_possible(line)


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
    text = _without_files(text)
    if not same:
        return re.search(pattern, text) is not None
    owner = _owner(name)
    for found in re.finditer(pattern, text):
        said = found[1].removesuffix("::")
        if said and not any(f"::{_owner(other)}".endswith(f"::{said}") for other in same) and (
                not owner or f"::{owner}".endswith(f"::{said}")):
            return True
    return False


def _without_files(text: str) -> str:
    return _PLACE.sub(lambda token: " " if token["path"] else token[0], text)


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
