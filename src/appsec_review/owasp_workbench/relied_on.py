"""Callers and called functions that are only possible, in the reason of an answer.

A caller found through a base class or a pointer, or above such a call, may never run the asked function, and another
one may. A check in it therefore settles nothing. A citation of such a caller is refused where citations are checked,
but its source also travels as plain lines without an identity, and an answer can simply name it. This finds the callers
of a question that nothing establishes and that its rationale names, by their name or by their place. The same holds for a
function that the asked one only possibly calls: another one may run in its place.

When in doubt a function counts as named: that leaves a question undecided, the other mistake would pass a control.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import re
from typing import Any, NamedTuple

from appsec_review.line_numbers import line_number

from . import call_context as calls, side_context
from .known_callers import place_of
from .unmet_condition import DOUBT

_MAX_NAMED = 3
NO_CODE = "whose code was not in the request"  # and nothing else is against the answer
_CALLED = re.compile(r"(?P<path>[^\n]+?):(?P<line>\d+)(?: (?P<name>[^\n:]+))?:(?: |$)")
_UNPLACED = re.compile(r"(?P<name>[^\n]+?): (?:calls the next one|hands the input back)")
_LINES = r"\d+(?:\s*(?:-|\u2013|to)\s*\d+)?"
_PLACE = re.compile(r"(?P<path>[\w./\\+-]+\.(?:c\+\+|h\+\+|c|cc|cpp|cxx|h|hh|hpp|hxx|inl|ipp|tpp|txx|inc|m|mm)(?!\w))|"
                    rf"(?:\blines?\s*|:|\bL)(?P<lines>{_LINES}(?:\s*(?:,|and|&)\s*{_LINES})*)", re.IGNORECASE)
# Words that speak of callers without naming one; a class or namespace called so is a name.
_OF_CALLERS = re.compile(r"(?<!\w)(?<!::)(?:callers?|call(?:ing)?[\s_-]*(?:sites?|paths?|chains?)|upstream|dispatchers?|"
                         r"input[\s_-]*routes?|(?:called|invoked)\s+(?:by|from)|calling\s+(?:code|functions?|methods?)|"
                         r"(?:every|each|all)\s+(?:\w+\s+)?(?:calls?\s+(?:pass(?:es)?|gives?|suppl(?:y|ies)|provides?)|"
                         r"entry[\s_-]*points?)|"
                         r"before\s+(?:this|the)\s+(?:function|method|handler|routine)\s+(?:is|gets)\s+(?:called|invoked|entered|reached))"
                         r"(?!\w|::)", re.IGNORECASE)
# These mostly speak of what the asked function gives back or gets, not of what a caller does: see ``_without_handed``.
_HANDED = re.compile(r"\bto\s+(?:(?:the|its|their|any|every|each|all)\s+)?callers?\b|\bcallers?(?:['\u2019]s?\b|-(?=\w))", re.IGNORECASE)
_CHECK = r"\w*(?:check|valid|guard|limit|authori[sz]|enforc|ensur|guarant|reject|verif|restrict|clamp|saniti[sz])"
# That a length fits whoever calls: this rests on no caller. The words have to end a sentence that says that a length matches
# or is bounded; one with any doubt, condition or contrast keeps them, and they then speak of callers like others do.
_FITS = re.compile(r"\b(?:match(?:es|ing)|equals?|bounded)\b", re.IGNORECASE)
_WHOEVER_CALLS = re.compile(
    r"\b(?:regardless|irrespective|independent(?:ly)?)\s+of\s+"
    r"(?:(?:the|its|their|any|all|what|which|how|actual)\s+){0,2}callers?\s*[.;]?\s*\Z", re.IGNORECASE)
_THEIR_CHECK = re.compile(rf"\s*(?:(?!(?:is|are|was|were|has|have)\b)[\w-]+\s+){{0,2}}{_CHECK}", re.IGNORECASE)
_THEIR_LIMIT = re.compile(r"\w*['\u2019]s?\s+limit\s+(?:parameter|argument|value)\b", re.IGNORECASE)  # What they pass
_THEY_DO = re.compile(r"\s*,?\s*(?:which|who|that|to)\b", re.IGNORECASE)
_LEFT_TO = re.compile(r"\b(?:left|leav(?:es?|ing)|delegat\w*|defer\w*|entrust\w*|rel(?:y|ies)|up|responsib\w*)\b|"
                      r"\b(?:thanks|due|owing)\s*$", re.IGNORECASE)
_GIVES = re.compile(r"\b(?:return|report|giv|propagat|throw|expos|signal|visible|available|belong|error|fail|leak|disclos|sen[dt]|"
                    r"hands?\s+(?:back\s+)?(?:(?:the|its|an?|that|this)\s+)?(?:results?|values?|status|codes?|copy|data)\b)",
                    re.IGNORECASE)
_SENTENCES = re.compile(r"(?<=[.;!?])(?=\s)|(?<=\n)")
_CALLER_NAMED = re.compile(r"\b(?:[Cc]allers?|(?:called|invoked)\s+(?:by|from))[\s`'\"]+(?:(?:the|an?)[\s`'\"]+)?"
                           r"(~?\w+)(?!\w|::)")


Place = tuple[str, tuple[int, int] | None]  # a path and lines in it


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
    known: Sequence[Mapping[str, Any]] = ()  # what the run knows about all callers, see ``known_callers``
    local: bool = False  # the asked function's own code can decide the question


def callers(context: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]], primaries: Iterable[str],
            *, bound: Iterable[str] = (), reached: Iterable[Mapping[str, Any]] = (),
            known: Sequence[Mapping[str, Any]] = (), local: bool = False) -> Callers:
    """The known callers of these questions.

    ``bound`` holds the cited records in whose source a plain call of the asked function by its name was found, ``reached``
    what established calls lead to from the asked function, ``known`` all callers that the run knows.
    """
    primaries = set(primaries)
    found = [*_callers(context, records, primaries, set(bound)), *(
        _known(caller) for item in known for caller in item["callers"])]
    called = list(_called(context, records, primaries, reached))
    sure = [caller for caller in found if caller.established]
    asked = [Caller((record["source_subject"]["name"],), locator["path"], tuple(locator["lines"]), True)
             for identity in sorted(primaries) if (record := records.get(identity)) and "source_subject" in record
             and "lines" in (locator := record["reference"]["locator"])]
    return Callers(asked, sure, _not_among(sure, found), called,
                   _not_among([item for item in called if item.established], called), known, local)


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
        if _makes_what_ends(known, caller):
            continue
        if any(_says_caller(known, rationale, name, others) or _short(name) in as_callers for name in caller.names) \
                or _points_at(_places_for(known, caller, places), caller, others):
            said[_placed(caller)] = None
    return list(said)


def all_callers(callers: Callers, rationale: str, cited: Iterable[tuple[str, Sequence[int]]] = (),
                given: Iterable[str] = ()) -> tuple[list[str], list[str]]:
    """The gap and the limitations of an answer without a fault whose rationale rests on callers.

    What some callers check says nothing about the others, so the rationale has to name every one, and they have to be all
    that there are. If it names a caller of a caller, that holds on both levels. A rationale that speaks of callers also
    names those that it cites: ``cited`` holds their paths and lines. The code of every one has to be in the request that
    the answer is for: ``given`` holds the calls for which it is, see ``known_callers.given_callers``.
    """
    if not callers.asked:
        return [], []
    cited = [(calls._spelling(path), (lines[0], lines[1])) for path, lines in cited]
    said = _without_whoever(callers, _without_files(rationale))
    word = _OF_CALLERS.search(said if cited else _without_handed(said))
    cited = cited if word else []
    places = _places(rationale, callers.asked[0].path, {item.path for item in (
        *callers.asked, *callers.established, *callers.called) if item.path})
    levels = []
    for known in callers.known:
        direct = [caller for caller in dict.fromkeys(_known(caller) for caller in known["callers"] if "toward" not in caller)
                  if not any(_is(caller, asked) for asked in callers.asked)]  # It can call itself.
        seen = {caller: any(caller.lines and calls._spelling(caller.path) == path and _overlap(caller.lines, lines)
                            for path, lines in cited) for caller in direct}
        said = [caller for caller in direct if seen[caller] or _named(callers, caller, rationale, places)]
        if all(_makes_what_ends(callers, caller) for caller in said):
            said = []
        if len(direct) > 1 and said:  # Then a caller called "check" isn't named by the word alone.
            seen.update((caller, seen[caller] or _surely_named(caller, rationale, places)) for caller in said)
        else:
            seen = dict.fromkeys(said, True)
        if known.get("above"):
            said = [caller for caller in said if not any(_is(caller, near) for near in levels[0][1])]
        levels.append((known, direct, said, [caller for caller in direct if not seen.get(caller)]))
    given = frozenset(given)
    if not any(said for _, _, said, _ in levels):
        for known, direct, _, _ in levels[:1] if word else ():
            if known["because"] or len(direct) > 1:
                return [f"the rationale speaks of callers (\"{' '.join(word[0].split())}\") without saying which, and "
                        f"{known['name']} has {len(direct)} known: " + ("; ".join(known["because"]) or _some(
                            [_placed(caller) for caller in direct]))], []
            return _without_code(known, direct, given), _limits(known)
        return [], []
    gaps, limits = [], []
    for known, direct, said, unsaid in levels:
        if not said and known.get("above"):
            continue
        if unsaid:
            gaps.append(f"the rationale rests on {len(direct) - len(unsaid)} of {len(direct)} known callers of "
                        f"{known['name']}; it does not name {_some([_placed(caller) for caller in unsaid])}")
        elif unsure := [caller for caller in direct if not caller.established
                        and not any(_same(caller, other, direct) for other in callers.established)]:
            gaps.append(f"the rationale rests on callers of {known['name']} that are only possible: "
                        + _some([_placed(caller) for caller in unsure]))
        elif known["because"]:
            gaps.append(f"the rationale rests on callers of {known['name']}, and there can be others: "
                        + "; ".join(known["because"]))
        elif without := _without_code(known, direct, given):
            gaps += without
        else:
            limits += _limits(known)
    return gaps, list(dict.fromkeys(limits))


def _without_whoever(known: Callers, text: str) -> str:
    """The text without "regardless of callers", if the asked function's own code can decide the question."""
    def without(sentence: str) -> str:
        left = _WHOEVER_CALLS.sub(" ", sentence)
        return left if _FITS.search(left) and not DOUBT.search(left) and not _OF_CALLERS.search(left) else sentence
    return "".join(map(without, _SENTENCES.split(text))) if known.local else text


def _makes_what_ends(known: Callers, caller: Caller) -> bool:
    """A constructor of the class whose destructor is asked about, or that class.

    An answer names it for what it does with the members, and that holds whether or not it also runs the destructor.
    """
    ended = {_short(name)[1:] for asked in known.asked for name in asked.names if _short(name).startswith("~")}
    return bool(ended) and {_short(name) for name in caller.names} <= ended


def _without_handed(rationale: str) -> str:
    """The rationale without the words for what callers get, such as "returned to the caller" or "the caller's buffer".

    They stay if the sentence can mean that the callers do the check: "left to the callers", "the caller's length check".
    """
    def without(sentence: str) -> str:
        def handed(found: re.Match[str]) -> str:
            before, after = sentence[:found.start()], sentence[found.end():]
            if theirs_of := re.match(r"['\u2019]s?(?!\w)", after):  # "to the caller's buffer"
                theirs = _LEFT_TO.search(before) or _THEIR_CHECK.match(after[theirs_of.end():])
            elif found[0][:2].casefold() != "to":
                theirs = _THEIR_CHECK.match(after) and not _THEIR_LIMIT.match(found[0][6:] + after)
            else:
                theirs = _LEFT_TO.search(before) or _THEY_DO.match(after) or (
                    re.search(_CHECK, sentence, re.IGNORECASE) and not _GIVES.search(before))
            return found[0] if theirs else " "
        return _HANDED.sub(handed, sentence)

    return "".join(map(without, _SENTENCES.split(rationale)))


def _without_code(known: Mapping[str, Any], direct: Sequence[Caller], given: frozenset[str]) -> list[str]:
    """The gap that names the callers whose code the answer didn't have. Of one that calls twice it needs both calls."""
    unread = {_known(caller) for caller in known["callers"] if "toward" not in caller and place_of(caller) not in given}
    unread = [_placed(caller) for caller in direct if caller in unread]
    return [f"the rationale rests on callers of {known['name']} {NO_CODE}: {_some(unread)}"] if unread else []


def _limits(known: Mapping[str, Any]) -> list[str]:
    return [f"callers of {known['name']}: {limit}" for limit in known["limits"]]


def _named(callers: Callers, caller: Caller, rationale: str, places: Iterable[Place]) -> bool:
    others = [other for other in (*callers.asked, *callers.established, *callers.called)
              if calls._spelling(other.path) != calls._spelling(caller.path) or other.lines != caller.lines]
    return any(_says_caller(callers, rationale, name, others) for name in caller.names) \
        or _points_at(_places_for(callers, caller, places), caller, others)


def _surely_named(caller: Caller, rationale: str, places: Iterable[Place]) -> bool:
    """If a caller whose name is a plain word is written as code: with its class, quoted or with a bracket."""
    text = _without_files(rationale)
    return _points_at(places, caller, []) or any(
        _constructs(name) or not re.fullmatch(r"[A-Za-z][a-z]*", short := _short(name))
        or re.search(rf"(?:::|[`'\"]){short}(?!\w|::)|(?<!\w){short}[`'\"]?\(", text) for name in caller.names)


def _is(one: Caller, other: Caller) -> bool:
    return one.lines == other.lines and calls._spelling(one.path) == calls._spelling(other.path)


def _says_caller(known: Callers, rationale: str, name: str, others: Iterable[Caller]) -> bool:
    return _says_constructor(rationale, name) if _is_constructor(known, name) else _says(rationale, name, others)


def _is_constructor(known: Callers, name: str) -> bool:
    """A caller that has the name of its class, or of that of the asked function, is a constructor."""
    return _constructs(name) or _short(name) in {_short(_owner(asked)) for item in known.asked for asked in item.names}


def _places_for(known: Callers, caller: Caller, places: Iterable[Place]) -> Iterable[Place]:
    """A constructor is often in the file that declares the class: there a line given for a member doesn't mean it."""
    if not all(_is_constructor(known, name) for name in caller.names):
        return places
    exact = {path for path, lines in places if lines}
    return [(path, lines) for path, lines in places if lines or path not in exact]


def _known(caller: Mapping[str, Any]) -> Caller:
    lines = caller.get("lines") or (caller["line"], caller["line"])
    return Caller((caller["name"],), caller["path"] or "", tuple(lines) if caller["path"] else None, caller["match"] == "exact")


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
    return bool(_short(name)) and _short(_owner(name)) == _short(name)


def _says_constructor(text: str, name: str) -> bool:
    """A constructor is called like its class, and a rationale that names the class mostly speaks of the type."""
    short = re.escape(_short(name))
    return re.search(rf"(?<![\w~]){short}(?:::{short}(?!\w|::)|[`'\"]*\s+constructor\b)|"
                     rf"\bconstructor\s+(?:of|for)\s+(?:(?:the|an?)\s+)?[`'\"]*(?:[\w~]+::)*{short}(?!\w|::)", text) is not None


def of_callers(known: Callers, rationale: str) -> str | None:
    """The word with which a rationale speaks of callers, if every known caller is only possible."""
    if known.established or not known.possible:
        return None
    found = _OF_CALLERS.search(_without_whoever(known, _without_files(rationale)))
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


def _places(text: str, own: str, known: Iterable[str]) -> set[Place]:
    """The files and lines that a text names. Lines belong to the file named before them and to the one named directly
    after them; without either, to that of the asked function."""
    known = [f"/{calls._spelling(path)}" for path in known]
    found: set[Place] = set()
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
            first, *last = (line_number(number) for number in re.findall(r"\d+", part))
            waiting.append((first, last[0] if last else first))
            found.add((path, waiting[-1]))
    return found


def _points_at(places: Iterable[Place], caller: Caller, others: Iterable[Caller]) -> bool:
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
