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
_MOST_PER_CONSTANT, _MOST_OVERRIDES = 3, 2
_MAX_LEFT = 12  # named of what is not given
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
    left: list[str] = []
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
                found += _handed_on(whole, name, hide, through, left)
        for name in (_plain(one or other) for one, other in _MADE.findall(text)):
            if name not in seen:
                seen.add(name)
                found += _overrides(whole, name, hide, through, left)
        for use in _CONSTANT.finditer(text):
            if not (name := _plain(use[2])).startswith("std::") and (
                    function == asked.name or use[1] != "=" or _OF_AN_OBJECT.search(text, 0, use.start())):
                constants.setdefault(name, through)
    handlers: list[dict[str, Any]] = []
    wanted = sorted(constants, key=lambda name: not re.search(rf"(?<!\w){re.escape(simple_name(name))}(?!\w)", said))
    for number, name in enumerate(wanted):
        if number >= MAX_CONSTANTS or len(handlers) >= MAX_GIVEN:
            left += [f"code for {other} (not looked for)" for other in wanted[number:]]
            break
        handlers += _handlers(whole, name, asked, hide, constants[name], left)
    every = [*handlers, *found]
    given = every[:MAX_GIVEN]
    left = [*(f"{entry['name']} at {entry['path']}:{entry['lines'][0]}" for entry in every[MAX_GIVEN:]), *left]
    if given and left:
        given[-1]["not_shown"] = [*left[:_MAX_LEFT], *([f"and {len(left) - _MAX_LEFT} more"] if len(left) > _MAX_LEFT else [])]
    return given


def _plain(name: str) -> str:
    return re.sub(r"\s", "", name)


def _can_be(full: str, written: str) -> bool:
    """If a constant with this full name can be written so: the name of its `enum` may be left out."""
    parts, wanted = full.split("::"), written.split("::")
    return fits(full, written) or len(parts) > 1 and fits("::".join([*parts[:-2], parts[-1]]), "::".join(wanted))


def _handlers(whole: WholeSource, name: str, asked: Place, hide: Callable[[str], str],
              about: Mapping[str, Any], left: list[str]) -> list[dict[str, Any]]:
    """The places with a `case` for this constant that call something, those that do most first."""
    short = simple_name(name)
    cases: list[_Case] = []
    written = [identity for _, identity, own, language, text in whole.holding(short) if text and own and language == C_CPP
               and re.search(rf"\bcase\b[^;{{}}]*\b{re.escape(short)}\s*:", text)]
    if len(written) > MAX_PARSED:
        left.append(f"code for {name} (in {len(written)} files, too common to say what it is for)")
        return []
    for identity in written:
        try:
            cases += _cases(whole.code(identity), short, asked)
        except ValueError as exc:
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


def _handed_on(whole: WholeSource, name: str, hide: Callable[[str], str], about: Mapping[str, Any],
               left: list[str]) -> list[dict[str, Any]]:
    """The function whose address is handed on, if the source has one of this name."""
    places = [place for place in whole.members(*name.rsplit("::", 1)) if place.kind == FUNCTION]
    if len(places) > 1:
        left.append(f"{name} ({len(places)} definitions)")
        return []
    return [_whole_function(whole, place, hide, {"linked_by": "address", **about}) for place in places]


def _overrides(whole: WholeSource, name: str, hide: Callable[[str], str], about: Mapping[str, Any],
               left: list[str]) -> list[dict[str, Any]]:
    """What the class of an object that is made says it overrides."""
    found: list[Place] = []
    for place in [place for place in whole.look(name).places if place.kind == "type" and fits(place.name, name)][:1]:
        if not whole.is_one_class(name):
            continue
        code = whole.code(place.identity)
        body = "\n".join(code.text.split("\n")[place.lines[0] - 1:place.lines[1]])
        for member in dict.fromkeys(one for one in _OVERRIDES.findall(body) if not one.startswith("~")):
            owns = [own for own in whole.members(name, member) if own.kind == FUNCTION]
            found += owns[:1]
            left += [f"{own.name} at {own.path}:{own.lines[0]}" for own in owns[1:]]
    left += [f"{own.name} at {own.path}:{own.lines[0]}" for own in found[_MOST_OVERRIDES:]]
    return [_whole_function(whole, own, hide, {"linked_by": "override", **about}) for own in found[:_MOST_OVERRIDES]]


def _whole_function(whole: WholeSource, place: Place, hide: Callable[[str], str], about: Mapping[str, Any]) -> dict[str, Any]:
    return {"kind": QUEUED_WORK, "name": place.name, "path": place.path, "lines": list(place.lines), **about, "match": "possible",
            "text": side_context.excerpt(whole.source(place.identity).lines, *place.lines, hide=hide, most=_FUNCTION_LINES)}


def rests_on(given: Iterable[Mapping[str, Any]], said: Sequence[str], *, cited: Iterable[Mapping[str, Any]],
             asked: Sequence[Mapping[str, Any]]) -> list[str]:
    """What an answer can have from the possible handlers that it was ``given``: their names, or a check they may make.

    It speaks of one if it cites it, names it, its class or file, or names something that only its code has. A sentence
    about a check in other words has to say that the asked function makes it. ``cited`` are locators, ``asked`` records.
    """
    unsure = [entry for entry in given if entry["kind"] == QUEUED_WORK and side_context.is_possible(entry)]
    if not unsure:
        return []
    places, own = list(cited), _Own(asked, unsure)
    text = own.marked("\n".join(said))
    named = set()
    for entry in unsure:
        if (any(_names(text, name) for name in own.unlike(entry) if name and not _CALLS_NOTHING.match(name))
                or _names(text, entry["path"].rpartition("/")[2]) or any(
                    place.get("path") == entry["path"] and (lines := place.get("lines"))
                    and lines[0] <= entry["lines"][1] and entry["lines"][0] <= lines[1] for place in places)):
            named.add(entry["path"])
    if not named and any(map(_may_be_checked_later, _SENTENCE.split(text))):
        named = {"what works on the request later"}
    return sorted(named)


def _names(text: str, name: str) -> bool:
    return bool(re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text))


def _ends(full: str, name: str, mark: str = "::") -> bool:
    return f"{mark}{full}".endswith(f"{mark}{name}")


_MENTION = re.compile(r"(?<![\w~:])~?[A-Za-z_]\w*(?:::~?\w+)*")
_PLACED = re.compile(r"(?:\(\))?`?\s*[(\[,]?\s*(?:at\s+|in\s+)?([\w./-]+\.\w+):(\d+)")
_OWN = "\x00"  # stands for the asked function, or for what it calls, in the text of an answer


class _Own:
    """Which names in an answer surely mean the asked function, or what it calls, and not the possible code."""

    def __init__(self, asked: Sequence[Mapping[str, Any]], unsure: Sequence[Mapping[str, Any]]) -> None:
        self.names = [str((record.get("source_subject") or {}).get("name") or "").rpartition(" in ")[2] for record in asked]
        self.places = [(record.get("reference") or {}).get("locator") or {} for record in asked]
        self.code = "\n".join(blank(str(record.get("excerpt") or "")) for record in asked)
        self.short = {simple_name(name) for name in self.names}
        self.calls = set(_CALL.findall(self.code)) - self.short
        self.known = set(re.findall(r"\w+", "\n".join([*self.names, self.code]))) - self.short
        self.unsure = unsure
        self.shared = self.short & {name for entry in unsure for name in self.unlike(entry)}

    def unlike(self, entry: Mapping[str, Any]) -> set[str]:
        """The names in the possible code that the asked function doesn't have, and its own name if that code has it too."""
        return {*entry["name"].split("::"), *_CALL.findall(blank(str(entry.get("text") or "")))} - self.known

    def marked(self, text: str) -> str:
        text = _THE_FUNCTION.sub(_OWN, text)
        if any("handl" in name.lower() for name in self.short):
            text = _THE_HANDLER.sub(_OWN, text)
        return _MENTION.sub(lambda found: _OWN if self._is_meant(found[0], text[:found.start()], text[found.end():]) else found[0],
                            text).replace("`", "")

    def _is_meant(self, name: str, before: str, after: str) -> bool:
        if re.match(r"\.\w", after) or before.endswith(("/", "\\")):
            return False  # a file
        if "::" in name:
            return (any(_ends(own, name) for own in self.names) and not any(_ends(entry["name"], name) for entry in self.unsure)
                    or simple_name(name) in self.calls and _names(self.code, name))
        is_code = before.endswith("`") or after.startswith("(") or bool(
            re.search(r"[A-Z_\d]", name) and (_A_VERB.match(name) or not _BY_OTHERS.fullmatch(name)))
        if name in self.calls:
            return is_code
        if name not in self.short or before.endswith((".", "->")):
            return False
        return self._is_at(after) if name in self.shared else is_code

    def _is_at(self, after: str) -> bool:
        """If the text goes on with a line of the asked function."""
        return bool(found := _PLACED.match(after)) and not any(
            _ends(entry["path"], found[1], "/") for entry in self.unsure) and any(
            _ends(str(place.get("path")), found[1], "/") and (lines := place.get("lines"))
            and lines[0] <= int(found[2]) <= lines[1] for place in self.places)


_THE_FUNCTION = re.compile(r"(?i)\bth(?:e|is) (?:asked )?(?:function|method|routine)\b")
_THE_HANDLER = re.compile(r"(?i)\bth(?:e|is) handler\b")
_A_VERB = re.compile(r"(?:Execute|Dispatch|Receive|Consume)\Z")
_SENTENCE = re.compile(r"(?<=[.;!?])\s+|\n")
_CHECK = (r"(?:re-?|un)?(?:check|validat|verif|authori[sz]|enforc|reject|refus|den(?:y|ies)|guard|compar|ensur|restrict|confirm|"
          r"permission|owner|allow|bound|clamp|limit)")
_CHECKS = re.compile(rf"(?i)\b{_CHECK}")
_BY_OTHERS = re.compile(r"(?i)\b(?:queued|later|afterwards?|eventually|then|next|after|once|consum\w*|dispatch\w*|workers?|loops?|threads?|tasks?|"
                        r"jobs?|callbacks?|handlers?|tick|frame|receiv\w*|execut\w*|when (?:it|they|the \w+) (?:is|are|gets?|runs?)|"
                        r"process(?:ed|es|ing|or))\b")
_ITS_BRACKET = re.compile(rf"(?i)(?<={_OWN})\s*\((?![^()]*\b{_CHECK})[^()]*\)")
_PART = re.compile(r"[,:](?=\s)|[;()\u2013\u2014]|\b(?:and|or|but|while|because|as|since|so|whereas|although|though)\b", re.IGNORECASE)
# What one part of a sentence has to be if it has a word for a check: "Execute checks it", also "[loads it and] checks it",
_DOES = re.compile(rf"(?i)\s*{_OWN}?(?:\s*\b(?:itself|function|method|first|also|always|\w+ly)\b)*\s*(?:"
                   r"\b(?:re-?)?(?:checks|validates|verifies|authori[sz]es|enforces|rejects|refuses|denies|guards|compares|ensures|"
                   r"restricts|confirms|allows|bounds|clamps|limits)\b|"
                   rf"\b(?:performs|contains|applies|includes)\s+(?!no\b|not\b)(?:\w+\s+){{0,3}}{_CHECK})")
_GOES_ON = re.compile(r"\s*(?!(?:is|was|its|this|has|does)\b)[a-z]+s\b")
_ALSO_CHECKED = re.compile(r"(?i)\s*(?:(?:the|its|an?)\s+)?(?:\w+\s+)?(?:owner|ownership|permissions?|limit)[\s.]*\Z")
_DONE = re.compile(  # "it is checked in Execute", "it is checked before the request is stored"
    rf"(?i)\b(?:is|are|be|being)\s+(?:\w+ly\s+)?{_CHECK}\w*(?:\s+\w+){{0,3}}?\s+(?:(?:by|in|inside|within)\s+{_OWN}"
    r"(?=\s*(?:\Z|\.|before\b|(?:in|at|on)\s+lines?\b))|"
    r"before\s+(?:it|they|the\s+(?:request|message|command|event)s?)\s+(?:is|are)\s+(?:enqueu|stor|post|put|push|schedul))")
_ALSO_CHECKS = re.compile(r"(?i)\b(?:re-?|un)?(?:check|validat|verif|authori[sz]|enforc|reject|refus|den(?:y|ies)|guard|compar|ensur|confirm|"
                          r"allow|clamp|limits|restrict)")


def _may_be_checked_later(sentence: str) -> bool:
    """If this sentence, in which the asked function is marked, says of any check something else than that it is made there."""
    if not _CHECKS.search(sentence):
        return False
    if _BY_OTHERS.search(sentence):
        return True
    goes_on = checked = False  # the asked function is still what the sentence is about, and it has made a check
    for part in _PART.split(_ITS_BRACKET.sub("", sentence)):
        goes_on = part.lstrip().startswith(_OWN) or goes_on and bool(_GOES_ON.match(part))
        does = goes_on and _DOES.match(part)
        if _CHECKS.search(part) and not (checked and _ALSO_CHECKED.match(part)):
            found = does or _DONE.search(part)
            if not found or _ALSO_CHECKS.search(part[:found.start()] + part[found.end():]):
                return True
        checked = checked or bool(does)
    return False
