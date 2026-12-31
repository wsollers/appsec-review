"""Passes that rest on given code of which it is not certain that it is meant, or that all of it was given.

Whether code is certain is said by its entry in the request, not by the answer. So no wording is judged here: an answer that
names or cites such an entry is no pass, whatever it says about it. Where the entry is the answer to what was asked, as with
later work or the other uses of a released member, it doesn't have to be named.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import re
from typing import Any

from . import side_context
from .macros import FUNCTION, HELPER, LOGGED, MACRO
from .named_code import DECLARED_ONLY, MEMBER_USES, NAMED_CODE, QUEUED_WORK, SWITCH, UNNAMED
from .read_focus import simple_name
from .recorded_expansions import KIND as RECORDED
from .whole_source import blank, fits

ONLY_POSSIBLE = "the answer relies on code that was only given as possibly what is meant: "
NOT_ALL_GIVEN = "the answer relies on code that was not given in full: "
LATER_WORK = "what can work later on what the function puts away was only found as possible: "
OTHER_USES = "not every use of the released member is known to keep no copy of it: "
SWITCH_NOT_SAID = "the answer speaks of a switch without saying that it depends on it: "
_GIVEN = frozenset({NAMED_CODE, side_context.CALL, "definition", MACRO, FUNCTION, HELPER, LOGGED, RECORDED})
_LEFT_OUT = ("also_not_shown", "also_released_but_not_looked_for", "further_definitions", "list_may_be_incomplete",
             "includes_not_followed", "not_followed", "not_established")


def gaps(given: Iterable[Mapping[str, Any]], said: Iterable[str], *, evidence_ids: Iterable[str], asked: Iterable[str],
         cited: Sequence[Mapping[str, Any]], as_shipped: Sequence[str]) -> list[str]:
    """Why a pass can not stand on what its question was ``given``.

    ``said`` is all that the answer says, ``asked`` the names of the asked function, ``cited`` the places it cites and
    ``as_shipped`` the switches that it says it depends on.
    """
    text, wanted, asked = "\n".join(said), set(evidence_ids), [name for name in asked if name]
    given = [entry for entry in given if wanted & set(entry.get("primary_evidence_ids", ()))]
    settled = {entry.get("name") for entry in given if entry.get("kind") == RECORDED and _is_whole(entry)}
    found: dict[str, list[str]] = {}
    for entry in given:
        if entry.get("kind") == MACRO and entry.get("name") in settled:
            continue  # What the compiler recorded for each build takes the place of what the files leave possible.
        if (reason := _reason(entry, as_shipped)) and (
                reason in {LATER_WORK, OTHER_USES} or _is_used(entry, text, asked, cited)):
            path, lines = str(entry.get("path") or ""), entry.get("lines") or ()
            place = (f"{entry['name']} in {path}" if path else str(entry["name"])) if entry.get("name") else (
                f"{UNNAMED} at {path}:{'-'.join(map(str, lines))}")
            if place not in found.setdefault(reason, []):
                found[reason].append(place)
    return [reason + ", ".join(places) for reason, places in found.items()]


def _reason(entry: Mapping[str, Any], as_shipped: Sequence[str]) -> str:
    """Why this entry carries no pass, or nothing if it can."""
    kind = entry.get("kind")
    if kind == QUEUED_WORK:
        return LATER_WORK
    if kind == MEMBER_USES:
        return "" if entry.get("all_uses") and _is_whole(entry) else OTHER_USES
    if kind == SWITCH:
        return "" if any(fits(entry["name"], name) for name in as_shipped) else SWITCH_NOT_SAID
    if kind == NAMED_CODE and entry.get("match") == "possible" or entry.get("ambiguous"):
        return ONLY_POSSIBLE
    if kind in _GIVEN and entry.get("relation") != "caller" and not _is_whole(entry):  # of callers, see `relied_on`
        return NOT_ALL_GIVEN
    return ""


def _is_whole(entry: Mapping[str, Any]) -> bool:
    if any(entry.get(key) for key in _LEFT_OUT):
        return False
    if "definitions" in entry:
        return bool(entry["definitions"] or entry.get("not_compiled")) and all(_is_known(item) for item in entry["definitions"])
    text = str(entry.get("text") or "")
    return bool(text) and text != side_context.NO_ROOM and side_context.CUT_ENDS not in text and not (
        entry.get("found_as") == DECLARED_ONLY and "(" in blank(text))


def _is_known(macro: Mapping[str, Any]) -> bool:
    """If this text is all that the macro stands for, or the compiler recorded that it stands for nothing."""
    if macro.get("expands_to_no_code"):
        return not macro.get("limit")
    return not any(macro.get(key) for key in ("note", "limit", "further_uses")) and not str(
        macro.get("definition")).endswith(" ...") and all(_is_known(inner) for inner in macro.get("uses", ()))


def _is_used(entry: Mapping[str, Any], text: str, asked: Sequence[str], cited: Sequence[Mapping[str, Any]]) -> bool:
    """If the answer names this code, its class or its file, or cites its lines."""
    path, lines = str(entry.get("path") or ""), entry.get("lines")
    if path and any(place.get("path") == path and (not lines or not place.get("lines") or _meet(place["lines"], lines))
                    for place in cited):
        return True
    names = [str(entry.get("name") or UNNAMED), *([entry["looked_for"]] if entry.get("looked_for") else []), *entry.get("not_looked_for", ()),
             *(place.partition(" at ")[0] for place in entry.get("also_not_shown", ()))]
    if UNNAMED in names:
        return True  # It was looked up for this question, and only its lines are known.
    text = _without_the_asked(text, asked, names)
    parts = {simple_name(name) for name in names}
    parts |= {simple_name(holder) for name in names if (holder := name.rpartition("::")[0])
              and not any(simple_name(holder) == simple_name(own.rpartition("::")[0]) for own in asked)}
    if any(re.search(rf"(?<![\w~]){re.escape(part)}(?!\w)", text) for part in parts):
        return True
    file = re.escape(re.split(r"[\\/]", path)[-1])
    return bool(path) and any(
        not used[1] or not lines or _meet((int(used[1]), int(used[2] or used[1])), lines) for used in re.finditer(
            rf"(?<!\w){file}(?!\w)(?:(?:\s*:\s*|,?\s+\(?lines?\s+)(\d+)(?:\s*(?:-|to)\s*(\d+))?)?", text))


def _meet(one: Sequence[int], other: Sequence[int]) -> bool:
    return one[0] <= other[-1] and other[0] <= one[-1]


def _without_the_asked(text: str, asked: Sequence[str], names: Sequence[str]) -> str:
    """The text without the places that name the asked function with its class, unless they can mean this code too."""
    def left(used: re.Match[str]) -> str:
        own = any(f"::{name}".endswith(f"::{used[0]}") for name in asked)
        return " " if own and not any(fits(name, used[0]) for name in names) else used[0]
    return re.sub(r"(?<![\w:])(?:[A-Za-z_]\w*::)+~?[A-Za-z_]\w*", left, text)
