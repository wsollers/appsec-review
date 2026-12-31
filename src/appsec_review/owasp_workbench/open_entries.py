"""Passes that rest on given code of which it is not certain that it is meant, or that all of it was given.

Whether code is certain is said by its entry in the request, not by the answer. So the answer isn't read here at all: "the
helper rejects it" rests on such code as much as an answer with its name. One uncertain entry for the asked function is enough
for no pass. Only a switch can be settled by the answer, which then says that it depends on it.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from . import side_context
from .macros import FUNCTION, HELPER, LOGGED, MACRO
from .named_code import DECLARED_ONLY, MEMBER_USES, NAMED_CODE, QUEUED_WORK, SWITCH, UNNAMED
from .recorded_expansions import KIND as RECORDED
from .whole_source import blank, fits

ONLY_POSSIBLE = "code for this question was only given as possibly what is meant: "
NOT_ALL_GIVEN = "code for this question was not given in full: "
LATER_WORK = "what can work later on what the function puts away was only found as possible: "
OTHER_USES = "not every use of the released member is known to keep no copy of it: "
SWITCH_NOT_SAID = "the code depends on a switch, and the answer does not say so: "
_GIVEN = frozenset({NAMED_CODE, side_context.CALL, "definition", MACRO, FUNCTION, HELPER, LOGGED, RECORDED})
_LEFT_OUT = ("also_not_shown", "also_released_but_not_looked_for", "further_definitions", "list_may_be_incomplete",
             "includes_not_followed", "not_followed", "not_established")


def gaps(given: Iterable[Mapping[str, Any]], *, evidence_ids: Iterable[str], as_shipped: Sequence[str]) -> list[str]:
    """Why a pass can not stand on what was ``given`` for the asked function; ``as_shipped`` are the switches that the answer
    says it depends on."""
    wanted = set(evidence_ids)
    given = [entry for entry in given if wanted & set(entry.get("primary_evidence_ids", ()))]
    settled = {entry.get("name") for entry in given if entry.get("kind") == RECORDED and _is_whole(entry)}
    found: dict[str, list[str]] = {}
    for entry in given:
        if entry.get("kind") == MACRO and entry.get("name") in settled:
            continue  # What the compiler recorded for each build takes the place of what the files leave possible.
        if reason := _reason(entry, as_shipped):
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
        return OTHER_USES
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

