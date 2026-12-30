"""Code that helps to answer a question but is no evidence of its request.

A caller in another component, a few lines around the call in a caller that is too long to send, the definition of a
macro in a header no question is about: the request may not cite them, because a citation has to resolve inside its
own component. They travel beside the linked callers, each with the questions it is for.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from os.path import commonprefix
from typing import Any

from appsec_review.storage import canonical_json

CALL = "call"
MAX_WHOLE_LINES = 60  # a longer function is sent in part
_HEAD, _BEFORE, _AFTER = 6, 24, 10
_CUT = "[lines {first}-{last} not shown]"

NO_ROOM = "[not shown: no room in this request]"
CUT_ENDS = " not shown]"  # as every note about left out lines does
_OF_DEFINITIONS = frozenset({"definitions", "further_definitions"})

_QUESTIONS = "the questions of its `primary_evidence_ids`"
_RULE = ("`{name}` holds code read from the reviewed source for {questions}. It has no "
         "evidence identity, so it cannot be cited: cite the asked function, and name the path and lines of the context "
         "in the rationale. That is enough for a prerequisite or criterion it settles, ")
_ALL_COUNTS = "and none of it needs to be requested again."
_SOME_POSSIBLE = "but what is marked `possible` settles none. Nothing of it needs to be requested again."
_KINDS = {
    CALL: " A `caller` calls the asked function and a `callee` is called by it; one marked `possible` is not an "
          "established call. Lines that are not shown are said to be missing and can hold a check.",
}
_POSSIBLE: dict[str, Callable[[Mapping[str, Any]], bool]] = {
    CALL: lambda entry: entry["relation"] == "caller" and entry["match"] == "possible"}


def register(kind: str, text: str, *, possible: Callable[[Mapping[str, Any]], bool] | None = None) -> None:
    """What the entries of this kind mean; said only in a request that has one. ``possible`` finds an entry
    with a caller, or a call on the way to one, that is only possible."""
    _KINDS[kind] = text
    if possible:
        _POSSIBLE[kind] = possible


def is_possible(entry: Mapping[str, Any]) -> bool:
    """If a caller in this entry is marked `possible`; the words for possible called functions are in every request."""
    return entry["kind"] in _POSSIBLE and _POSSIBLE[entry["kind"]](entry)


def rule(entries: Iterable[Mapping[str, Any]], *, questions: str | None = None) -> str:
    """What the entries of `context` are, or those of `definitions` when they come later with another scope."""
    entries = list(entries)
    said = _RULE.format(name="definitions" if questions else "context", questions=questions or _QUESTIONS) + (
        _SOME_POSSIBLE if any(map(is_possible, entries)) else _ALL_COUNTS)
    kinds = {entry["kind"] for entry in entries}
    return said + "".join(text for kind, text in sorted(_KINDS.items()) if kind in kinds)


def once(entries: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Every entry one time, with all the questions it is for."""
    found: dict[bytes, dict[str, Any]] = {}
    for entry in entries:
        shown = {key: value for key, value in entry.items() if key != "primary_evidence_ids"}
        known = found.setdefault(canonical_json(shown), {"primary_evidence_ids": [], **shown})
        known["primary_evidence_ids"] = sorted({*known["primary_evidence_ids"], *entry["primary_evidence_ids"]})
    return list(found.values())


def length(entry: Mapping[str, Any]) -> int:
    """The characters of code in an entry."""
    return len(entry.get("text") or "") + sum(
        len(item.get("definition") or "") for definition in entry.get("definitions", ())
        for item in (definition, *definition.get("uses", ())))


def only_named(entry: Mapping[str, Any]) -> dict[str, Any]:
    """The entry without its code, for a request that has no room for it."""
    if "definitions" in entry:
        return {**{key: entry[key] for key in entry if key not in _OF_DEFINITIONS}, "definitions": [],
                "further_definitions": len(entry["definitions"]) + entry.get("further_definitions", 0)}
    return {**entry, "text": NO_ROOM}


def of_questions(entries: Iterable[Mapping[str, Any]], primaries: Iterable[str]) -> list[dict[str, Any]]:
    """The entries for these questions, without the questions that are not asked."""
    wanted = set(primaries)
    return [{**entry, "primary_evidence_ids": own} for entry in entries
            if (own := [identity for identity in entry["primary_evidence_ids"] if identity in wanted])]


def hidden(lines: Sequence[str], hide: Callable[[str], str]) -> list[str]:
    """The lines with the credentials of the whole text hidden: one can begin on a line that is not sent."""
    clean = hide("\n".join(lines)).split("\n")
    if len(clean) == len(lines):
        return clean
    before = min(len(commonprefix([[*lines], clean])), len(lines) - 1)
    after = min(len(commonprefix([[*lines][::-1], clean[::-1]])), len(clean) - before, len(lines) - before - 1)
    # What was hidden went over several lines: their number stays, all of the new text is on the first.
    changed, left_out = "\n".join(clean[before:len(clean) - after]), len(lines) - before - after - 1
    return [*clean[:before], changed, *["<redacted>"] * left_out, *clean[len(clean) - after:]]


def excerpt(lines: Sequence[str], first: int, last: int, around: int | None = None, *,
            hide: Callable[[str], str], most: int = MAX_WHOLE_LINES) -> str:
    """The lines ``first`` to ``last``; of a long function its head and the lines around one of its calls.

    ``hide`` takes out the credentials. It reads the whole function, before a part is left out.
    """
    if last - first < most:
        return hide("\n".join(lines[first - 1:last]))
    lines = hidden(lines[first - 1:last], hide)
    if around is None:
        shown = [(first, first + most - 1)]
    else:
        head, start = first + _HEAD - 1, max(first, around - _BEFORE)
        end = min(last, around + _AFTER)
        shown = [(first, end)] if start <= head + 1 else [(first, head), (start, end)]
    parts, position = [], first
    for start, end in shown:
        if start > position:
            parts.append(_CUT.format(first=position, last=start - 1))
        parts += lines[start - first:end - first + 1]
        position = end + 1
    if position <= last:
        parts.append(_CUT.format(first=position, last=last))
    return "\n".join(parts)
