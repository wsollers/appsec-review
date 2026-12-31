"""Answers that hold only while a build option or a runtime setting has the value it is shipped with.

A model that finds the code right as shipped, but not with another value of a switch, has no fitting verdict: it is no
failure, and to call it a pass would hide the switch. It gets the definition of the switch, and says in a fixed sentence that
its answer depends on it. Such an answer is a result of its own and counts nowhere as a pass.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
import re
from typing import Any

from . import named_code, side_context
from .named_code import SWITCH
from .read_focus import simple_name
from .whole_source import FUNCTION, ONE_OF, VALUE, Place, WholeSource, blank, choose, fits, is_exact

FIELD = "depends_on_switch"  # of an accepted answer: the names
DEPENDS_ON_SWITCH = "depends_on_switch"  # the final outcome and disposition of a question
HOLDS_AS_SHIPPED = "holds only with the shipped value of "
NOT_SHOWN = "the answer depends on a switch whose definition it was not given: "
UNNAMED = "the answer holds only as shipped and does not name the switch"
MAX_SWITCHES = 3  # per answer
_MAX_FUNCTION_LINES = 60
_MOST_VALUES = 3

side_context.register(SWITCH, (
    " A `switch` entry is the definition of a build option or runtime setting that an answer spoke of; the values that it "
    "reads can be in `named_code` entries. That a running system can have another value is alone no reason for cannot_verify. "
    "If the shown source sets the shipped value, and the code meets the criterion with this value but not with another one, "
    "answer satisfied, say in rationale what sets the value, and put into limitations exactly this sentence, with the `name` "
    "of the entry: `Holds only while NAME is as shipped.` It is then reported as depending on the switch, not as a "
    "pass. If the code does not meet the criterion with the shipped value, answer not_satisfied. If the shipped value or other "
    "code that the answer needs is not shown, answer cannot_verify."))

_SAID = re.compile(r"\bholds only while `?((?:[A-Za-z_]\w*::)*~?[A-Za-z_]\w*)`? is as shipped\b\s*\.?\s*", re.I)
_AS_SHIPPED = re.compile(r"\bas (?:\w+ )?shipped\b", re.I)
_SPEAKS_OF_SWITCH = re.compile(
    r"(?i)\btoggl|\bswitch(?:es|ed)?\b(?! (?:statement|case))|\bsettings?\b|\bconfig|\b(?:en|dis)abl|\bfeature flag|\bbuild (?:option|flag|type)"
    r"|\b(?:release|shipping|debug|retail) build|\bcompiled? (?:in|out)\b|\bcompile-time (?:option|flag)|\bdefault value")
_UNDER_A_CONDITION = re.compile(
    r"(?i)\b(?:if|when|while|unless|until|provided|providing|assum\w*|(?:as|so) long as|depend\w*|requir\w*|relies|needs?|must|"
    r"(?:holds?|safe|correct|valid|true|satisf\w*|bounded|enforced|check\w*|met|secure|protected|works?)\b[^.;]{0,30}\b(?:only|solely)|"
    r"(?:only|solely)\b[^.;]{0,30}\b(?:holds?|safe|correct|valid|true|satisf\w*|bounded|enforced|check\w*|met|secure|protected|works?))\b")
_HAS_VALUE = re.compile(
    r"\b(?:[A-Z][A-Z0-9]*_[A-Z0-9_]+|k[A-Z]\w*|[bgs]_?[A-Z]\w*)\b\W{0,3}(?:(?:is(?! (?:only )?(?:an?|the) )|are|be|being|stays?|remains?|keeps?|has|was|were)\b"
    r"|==?|equals?\b|set\b|defined\b|(?:un)?changed\b)")
_NAMED_AS_SWITCH = re.compile(r"(?:En|Dis)abled?(?![a-z])|Toggle|(?<![A-Z])(?:EN|DIS)ABLED?(?![A-Z])")
_SENTENCE = re.compile(r"(?<=[.;])\s+|\n")
_DECIDES = re.compile(r"\b(?:if|while|return|assert)\b|\?|&&|\|\||!")
_BUILT = re.compile(r"(?m)^[ \t]*#[ \t]*(?:el)?if\w*\b.*")
_CONSTANT = re.compile(r"[=({,]\s*(?:true|false|[-+]?\d[\w.]*)\s*[)},;]")
_IS_BOOL = re.compile(r"\b(?:bool|BOOL)\b")


def names_in(said: str, names: Iterable[str]) -> list[str]:
    """The names that the text speaks of as something that is switched on or off, in the order of the text."""
    parts = [part for part in _SENTENCE.split(said) if part]
    found = []
    for name in set(names):
        used = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)")
        at = [number for number, part in enumerate(parts) if used.search(part)
              and (_NAMED_AS_SWITCH.search(name) or _SPEAKS_OF_SWITCH.search(part))]
        if at:
            found.append((not _NAMED_AS_SWITCH.search(name), at[0], name))
    return [name for *_, name in sorted(found)]


def entries(whole: WholeSource, codes: Iterable[str], *, said: str, names: Iterable[str], own: str,
            hide: Callable[[str], str]) -> list[dict[str, Any]]:
    """The switches that an answer speaks of and that decide something in the ``codes``, with what they are set to.

    Only one that the whole source defines once is given: with several it is not known which value is shipped.
    """
    codes = list(codes)
    lines = [line for code in codes for line in blank(code).splitlines() if _DECIDES.search(line)]
    lines += [line for code in codes for line in _BUILT.findall(code)]
    found: list[dict[str, Any]] = []
    given = 0
    for name in names_in(said, names):
        short = simple_name(name)
        if not any(re.search(rf"(?<!\w){re.escape(short)}(?!\w)", line) for line in lines):
            continue
        entry = _macro(whole, short, hide)
        if entry is None and (place := _only(whole, name, own)) is not None:
            entry = _defined(whole, place, short, hide)
        if entry is None:
            continue
        given += 1
        if given > MAX_SWITCHES:
            found.append(side_context.only_named(entry))
            continue
        found.append(entry)
        if entry.get("function"):
            found += _values(whole, entry, own, hide)
    return found


def _only(whole: WholeSource, name: str, own: str) -> Place | None:
    chosen = choose(whole, name, own)
    if chosen is None or chosen.match == ONE_OF or not chosen.complete or len(chosen.places) != 1:
        return None
    return chosen.places[0] if is_exact(chosen.places[0].name, name) else None


def _macro(whole: WholeSource, name: str, hide: Callable[[str], str]) -> dict[str, Any] | None:
    found = whole.look(name)
    if not found.macros or found.places:
        return None
    entry = next(iter(named_code.of_macro(whole, name, hide)), None)
    if entry is None or [bool(item.get("definition")) for item in entry.get("definitions", ())] != [True]:
        return None  # With several it is open which one the shipped program has.
    return {**entry, "kind": SWITCH}


def _defined(whole: WholeSource, place: Place, name: str, hide: Callable[[str], str]) -> dict[str, Any] | None:
    """The definition if it can be a switch: a value set to a constant, or a short function that says yes or no."""
    entry = named_code.definition(whole, place, name, hide)
    if entry is None:
        return None
    code = blank(entry["text"])
    if place.kind == VALUE and _CONSTANT.search(code):
        return {**entry, "kind": SWITCH}
    if (place.kind == FUNCTION and place.lines[1] - place.lines[0] < _MAX_FUNCTION_LINES
            and _IS_BOOL.search(code.partition("(")[0])):
        return {**entry, "kind": SWITCH, "function": True}
    return None


def _values(whole: WholeSource, entry: Mapping[str, Any], own: str, hide: Callable[[str], str]) -> list[dict[str, Any]]:
    """What a function that is a switch reads: the values of its own file that it names."""
    code = blank(entry["text"]).partition("{")[2]
    holder = entry["name"].rpartition("::")[0] or own
    found = []
    for name in dict.fromkeys(re.findall(r"(?<![\w.>])[A-Za-z_]\w*(?!\w|\s*\()", code)):
        if len(found) >= _MOST_VALUES or named_code.is_a_word(name):
            continue
        place = _only(whole, name, holder)
        if place is not None and place.kind == VALUE and place.path == entry["path"]:
            if (value := named_code.definition(whole, place, name, hide)) is not None:
                found.append(value)
    return found


def said(limitations: Iterable[Any], rationale: str) -> tuple[list[str], list[str]]:
    """The switches that an answer says it depends on, and its limitations without these sentences."""
    texts = [str(text) for text in limitations]
    names = [name for text in (*texts, rationale) for name in _SAID.findall(text)]
    return list(dict.fromkeys(names)), [left for text in texts if (left := _SAID.sub("", text).strip()) or not text]


def unnamed(limitations: Iterable[str]) -> bool:
    """If an answer limits itself to the program as shipped, or to a value or build, without the sentence that names the switch."""
    return any(_AS_SHIPPED.search(clause) or _UNDER_A_CONDITION.search(clause) and (
        _SPEAKS_OF_SWITCH.search(clause) or _HAS_VALUE.search(clause)) for text in limitations for clause in _SENTENCE.split(text))


def not_given(names: Iterable[str], context: Iterable[Mapping[str, Any]], primaries: Sequence[str]) -> list[str]:
    """Those of the names of which the question did not get the definition as that of a switch."""
    held = [entry["name"] for entry in context if entry.get("kind") == SWITCH and has_code(entry)
            and set(primaries) & set(entry.get("primary_evidence_ids", ()))]
    return [name for name in names if not any(fits(entry, name) for entry in held)]


def has_code(entry: Mapping[str, Any]) -> bool:
    text = entry.get("text")
    return bool(entry.get("definitions")) or bool(text) and text != side_context.NO_ROOM and side_context.CUT_ENDS not in text


def of_both(first: Mapping[str, Any], second: Mapping[str, Any]) -> list[str]:
    """The switches on which the result depends if two accepted answers find the code right as shipped, else none.

    One of them may not have seen the switch and pass the code without it. The result then depends on it all the same.
    """
    answers = (first, second)
    if any(answer["outcome"] != "satisfied" and not answer.get(FIELD) for answer in answers):
        return []
    return sorted({name for answer in answers for name in answer.get(FIELD, ())})
