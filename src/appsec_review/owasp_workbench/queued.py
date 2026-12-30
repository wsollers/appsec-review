"""The code that handles what a function puts away for later.

A function that hands a request to a queue ends before the request is worked on, so that no call leads from it to the code
that does the work. What links the two is in the source: a constant that the function puts into the request and that other
code has a `case` for, a function whose address it hands on, or an object that it makes and whose class overrides a
function of its base. No name of a queue, task or handler is known here.

None of these is a call, and the same constant may as well say which feature is asked for. So what is found is only possible.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
import re
from typing import Any, NamedTuple

from appsec_review.machine_faults import raise_machine_fault

from . import side_context
from .macros import MAX_PLACES
from .named_code import QUEUED_WORK
from .read_focus import simple_name
from .subject_selection import C_CPP
from .whole_source import FUNCTION, MAX_PARSED, VALUE, Code, Place, WholeSource, blank, fits

MAX_CONSTANTS = 10  # looked for, per answer
MAX_GIVEN = 4  # places, per answer
_MOST_PER_CONSTANT = 3
_BLOCK_LINES, _HEAD_LINES, _FUNCTION_LINES = 45, 4, 60

side_context.register(QUEUED_WORK, (
    " A `queued_work` entry is code that can work later on what the asked function, or the function in `through`, puts away: "
    "a request with the constant `constant` that this code has a `case` for, a function whose address is handed on, or the "
    "override of an object that is made there. `linked_by` says which of these it is. The link was found in the text and is "
    "no call: check that this code gets the same kind of object. `other_places` have a `case` for the constant that does "
    "less or is not given. It may not be what works on the request, or not all of it."), possible=lambda _: True)

SPEAKS_OF_LATER = re.compile(
    r"(?i)queue|defer|dispatch|schedul|asynchron|\blater\b|\btasks?\b|\bjobs?\b|\bhandlers?\b|\bconsum|\bworkers?\b|\bpost(?:ed|s)\b"
    r"|callback|event loop|state machine|\bprocess(?:ed|ing|or)\b")

_CONSTANT = re.compile(
    r"([(,{]|(?<![=!<>])=)\s*(?:static_cast\s*<[^<>;]*>\s*\(\s*)?"
    r"((?:[A-Za-z_]\w*\s*::\s*)+[A-Za-z_]\w*|[A-Z][A-Z0-9]*_[A-Z0-9_]+)\s*(?=[,;)}])")
_OF_AN_OBJECT = re.compile(r"(?:\.|->)\s*\w+\s*\Z")  # `request.kind = X`; another assignment is the state of the function itself
_HANDED_ON = re.compile(r"[(,{=]\s*&\s*((?:[A-Za-z_]\w*\s*::\s*)+[A-Za-z_]\w*)\s*(?=[,;)}])")
_MADE = re.compile(r"\bnew\s+((?:[A-Za-z_]\w*\s*::\s*)*[A-Za-z_]\w*)\s*[({]|\bmake_(?:unique|shared)\s*<\s*((?:[A-Za-z_]\w*\s*::\s*)*[A-Za-z_]\w*)\s*>")
_LABEL = re.compile(r"\bcase\b((?:[^;{}:?]|::)*):(?!:)|\bdefault\s*:(?!:)")
_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*(?:<[^<>;(){}]*>\s*)?\(")
_CALLS_NOTHING = re.compile(r"(?:if|for|while|switch|return|sizeof|alignof|decltype|catch|\w+_cast|\w*assert\w*|\w*ASSERT\w*)\Z")
_OVERRIDES = re.compile(r"\b(~?[A-Za-z_]\w*)\s*\([^;{}]*\)[^;{}()]*\boverride\b")


class _Case(NamedTuple):
    """The statements that a `switch` of one function has for a constant."""

    function: str
    path: str
    first: int  # line of the function
    lines: tuple[int, int]
    calls: int
    source: Any


def entries(whole: WholeSource, codes: Iterable[tuple[str, str]], *, asked: Place, said: str,
            hide: Callable[[str], str]) -> list[dict[str, Any]]:
    """What can handle the things that this code puts away, at most `MAX_GIVEN`.

    ``codes`` are the name and code of the asked function first and then of others, of which those are read that it calls.
    What the answer ``said`` comes first.
    """
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    constants: dict[str, dict[str, Any]] = {}
    calls: set[str] = set()
    for function, text in codes:
        text = blank(text)
        if function == asked.name:
            calls = set(_CALL.findall(text))
        elif simple_name(function) not in calls:
            continue  # What a function deeper down puts away has little to do with the request.
        through = {} if function == asked.name else {"through": function}
        for name in map(_plain, _HANDED_ON.findall(text)):
            if name not in seen:
                seen.add(name)
                found += _handed_on(whole, name, hide, through)
        for name in (_plain(one or other) for one, other in _MADE.findall(text)):
            if name not in seen:
                seen.add(name)
                found += _overrides(whole, name, hide, through)
        for use in _CONSTANT.finditer(text):
            if not (name := _plain(use[2])).startswith("std::") and (
                    function == asked.name or use[1] != "=" or _OF_AN_OBJECT.search(text, 0, use.start())):
                constants.setdefault(name, through)
    handlers: list[dict[str, Any]] = []
    for name in sorted(constants, key=lambda name: not re.search(rf"(?<!\w){re.escape(simple_name(name))}(?!\w)", said))[:MAX_CONSTANTS]:
        handlers += _handlers(whole, name, asked, hide, constants[name])
        if len(handlers) >= MAX_GIVEN:
            break
    return [*handlers, *found][:MAX_GIVEN]


def _plain(name: str) -> str:
    return re.sub(r"\s", "", name)


def _can_be(full: str, written: str) -> bool:
    """If a constant with this full name can be written so: the name of its `enum` may be left out."""
    parts, wanted = full.split("::"), written.split("::")
    return fits(full, written) or len(parts) > 1 and fits("::".join([*parts[:-2], parts[-1]]), "::".join(wanted))


def _handlers(whole: WholeSource, name: str, asked: Place, hide: Callable[[str], str],
              about: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The places with a `case` for this constant that call something, those that do most first."""
    short = simple_name(name)
    cases: list[_Case] = []
    written = [identity for _, identity, own, language, text in whole.holding(short) if text and own and language == C_CPP
               and re.search(rf"\bcase\b[^;{{}}]*\b{re.escape(short)}\s*:", text)]
    if len(written) > MAX_PARSED:
        return []  # too common to say what it is for
    for identity in written:
        try:
            cases += _cases(whole.code(identity), short, asked)
        except (ValueError, OSError, UnicodeError) as exc:
            raise_machine_fault(exc)
    acting = sorted((case for case in cases if case.calls), key=lambda case: (-case.calls, case.path, case.lines))
    if not acting:
        return []
    if not any(place.kind == VALUE and _can_be(place.name, name) for place in whole.look(short).places):
        return []  # no constant, or one that the source has not
    found = []
    for case in acting[:_MOST_PER_CONSTANT]:
        others = [other for other in cases if other is not case]
        text = side_context.excerpt(case.source.lines, *case.lines, hide=hide, most=_BLOCK_LINES)
        if case.first < case.lines[0]:
            head = min(case.first + _HEAD_LINES - 1, case.lines[0] - 1)
            cut = [f"[lines {head + 1}-{case.lines[0] - 1}{side_context.CUT_ENDS}"] if head + 1 < case.lines[0] else []
            text = "\n".join([hide("\n".join(case.source.lines[case.first - 1:head])), *cut, text])
        found.append({"kind": QUEUED_WORK, "name": case.function, "path": case.path, "lines": list(case.lines),
                      "linked_by": "case", "constant": name, **about, "match": "possible",
                      **({"other_places": [{"path": other.path, "line": other.lines[0], "name": other.function}
                                           for other in others[:MAX_PLACES]]} if others else {}),
                      **({"further_places": len(others) - MAX_PLACES} if len(others) > MAX_PLACES else {}), "text": text})
    return found


def _cases(code: Code, short: str, asked: Place) -> list[_Case]:
    """The `case` blocks of this constant outside the asked function."""
    text, word = code.text, re.compile(rf"(?<!\w){re.escape(short)}(?!\w)")
    labels: dict[int, list[tuple[int, int, bool]]] = {}
    for label in _LABEL.finditer(text):
        if around := code.around(label.start()):
            labels.setdefault(around[0], []).append((label.start(), label.end(), bool(word.search(label[1] or ""))))
    found = []
    for brace, those in labels.items():
        end = (code.end(brace) or len(text)) - 1
        index = 0
        while index < len(those):
            last = index  # Labels with nothing between them share their statements.
            while last + 1 < len(those) and not text[those[last][1]:those[last + 1][0]].strip():
                last += 1
            stop = those[last + 1][0] if last + 1 < len(those) else end
            if any(own for *_, own in those[index:last + 1]):
                lines = code.line(those[index][0]), code.line(max(those[last][1], len(text[:stop].rstrip())) - 1)
                function = _function(code, lines[0])
                if function is not None and not _is(code, function, asked):
                    body = text[those[last][1]:stop]
                    calls = {name for name in _CALL.findall(body) if not _CALLS_NOTHING.match(name)}
                    found.append(_Case(function.name, code.source.path, function.first, lines, len(calls), code.source))
            index = last + 1
    return found
def _function(code: Code, line: int) -> Any:
    around = [item for item in code.source.subjects if item.kind == FUNCTION and item.first <= line <= item.last]
    return min(around, key=lambda item: item.last - item.first, default=None)


def _is(code: Code, function: Any, asked: Place) -> bool:
    return code.source.path == asked.path and function.first <= asked.lines[1] and asked.lines[0] <= function.last


def _handed_on(whole: WholeSource, name: str, hide: Callable[[str], str], about: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The function whose address is handed on, if the source has one of this name."""
    places = [place for place in whole.members(*name.rsplit("::", 1)) if place.kind == FUNCTION]
    return [_whole_function(whole, place, hide, {"linked_by": "address", **about}) for place in places] if len(places) == 1 else []


def _overrides(whole: WholeSource, name: str, hide: Callable[[str], str], about: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What the class of an object that is made says it overrides."""
    found = []
    for place in [place for place in whole.look(name).places if place.kind == "type" and fits(place.name, name)][:1]:
        if not whole.is_one_class(name):
            continue
        code = whole.code(place.identity)
        body = "\n".join(code.text.split("\n")[place.lines[0] - 1:place.lines[1]])
        for member in dict.fromkeys(one for one in _OVERRIDES.findall(body) if not one.startswith("~")):
            for own in [own for own in whole.members(name, member) if own.kind == FUNCTION][:1]:
                found.append(_whole_function(whole, own, hide, {"linked_by": "override", **about}))
    return found if len(found) <= 2 else []  # A class with many is no small piece of work that is put away.


def _whole_function(whole: WholeSource, place: Place, hide: Callable[[str], str], about: Mapping[str, Any]) -> dict[str, Any]:
    return {"kind": QUEUED_WORK, "name": place.name, "path": place.path, "lines": list(place.lines), **about, "match": "possible",
            "text": side_context.excerpt(whole.source(place.identity).lines, *place.lines, hide=hide, most=_FUNCTION_LINES)}


def rests_on(given: Sequence[Mapping[str, Any]], rationale: str) -> list[str]:
    """The files of possible handlers that a rationale names, or what it says a handler checks without naming one."""
    unsure = [entry for entry in given if entry["kind"] == QUEUED_WORK and side_context.is_possible(entry)]
    named = {entry["path"] for entry in unsure if re.search(rf"(?<!\w){re.escape(entry['path'].rpartition('/')[2])}(?!\w)", rationale)}
    if unsure and not named and _CHECKED_LATER.search(rationale):
        named = {"what works on the request later"}
    return sorted(named)


_LATER = r"(?:queued? (?:handler|worker|processor|consumer|task|work)|handler|consumer|dispatcher|later|when (?:it|the \w+) (?:is|are) (?:processed|handled|run))"
_CHECKS = r"(?:check|validat|verif|authori[sz]|enforc|reject|den(?:y|ies))"
_CHECKED_LATER = re.compile(rf"(?i)\b{_LATER}\b[^.;]{{0,80}}\b(?:re-?)?{_CHECKS}|\b(?:re-?)?{_CHECKS}\w*[^.;]{{0,80}}\b{_LATER}\b")
