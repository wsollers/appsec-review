"""Who calls an asked function, as far as the run knows, for an answer that names callers as missing.

A package keeps this unsent. An answer that is undecided for want of callers gets the code of the known ones, and a list
that says if these are all. "All" means: every known call is made by name, the code of every caller can be shown, and no
program store has a gap that concerns this function. A file that a store couldn't read fully concerns it if the text of
the file can name it. What else a store lacks for its program as a whole stays a limitation.

An answer without a fault can rest on callers only if the code of every one was in the request that it answers. The
name of a caller, or its place in a list, shows no check.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
import re
from typing import Any

from . import side_context
from .read_focus import SourceText

KNOWN_CALLERS = "known_callers"
MAX_CODE, CODE_BYTES = 8, 16_000  # callers given with their code in one turn
_WHOLE = 9_000  # characters: a longer caller is given in part, around its call
_MAX_LISTED = 12
SPEAKS_OF_CALLERS = re.compile(r"\b(?:callers?|call[ -]?(?:sites?|paths?|chains?)|called (?:by|from)|calling (?:code|functions?)|"
                               r"dispatch(?:er|ers|es|ing)?|input[_ ]route|upstream)\b", re.IGNORECASE)
side_context.register(KNOWN_CALLERS, (
    " A `known_callers` entry lists who calls the function `name`, one call a line: its place, the caller and, if it is not "
    "an established call by name, how it is made. `not given` says that the code of a caller isn't in this request. With "
    "`complete` true these are all callers that the builds in `builds` have, and no recorded gap concerns this function. "
    "Then `satisfied` or `not_applicable` can rest on them if the code of every single one is given and settles it: name "
    "each of them in the rationale. `limits` is what the records lack for the program as a whole. It belongs in "
    "`limitations` and is no reason for `cannot_verify`. With `complete` false there can be other callers, for the reasons "
    "in `because`: `satisfied` and `not_applicable` cannot rest on callers then, and asking for more of them does not help. "
    "Decide from the function itself if its own code settles the question, else answer `cannot_verify` with that reason. In "
    "both cases one caller with an established call that shows the fault is enough for `not_satisfied`. `call_line` is the "
    "line of the call, `call` how it is made if not by name. A caller with `toward` doesn't call the function itself, but "
    "the first one that `toward` names, which calls the next, and the last of them calls it."))


def of_calls(name: str, callers: list[dict[str, Any]], *, because: Iterable[str], limits: Iterable[str],
             builds: Iterable[str]) -> dict[str, Any]:
    """What a package keeps about the callers of one function."""
    direct = [caller for caller in callers if "toward" not in caller]
    unsure = sum(caller["match"] != "exact" for caller in direct)
    unseen = sum("lines" not in caller for caller in direct)
    because = [*because, *([] if direct else ["no call of it is recorded"]),
               *([f"the code around {unseen} of these calls can't be shown"] if unseen else [])]
    return {"name": name, "callers": callers, "builds": list(builds), "complete": not because and not unsure,
            "because": because, "possible": unsure, "limits": list(limits)}


def place_of(caller: Mapping[str, Any]) -> str:
    """Where a caller makes its call. One function can call the asked one at several places."""
    return f"{caller['path']}:{caller['line']}"


def covers(record: Mapping[str, Any], path: str, lines: Sequence[int]) -> bool:
    """If an evidence record holds these lines, without a cut."""
    held = (record.get("reference") or {}).get("locator") or {}
    return held.get("path") == path and bool(held.get("lines")) and held["lines"][0] <= lines[0] \
        and lines[1] <= held["lines"][1] and bool(record.get("excerpt")) \
        and not any("excerpt character cap" in str(gap) for gap in record.get("limitations", ()))


def shows(entry: Mapping[str, Any], caller: Mapping[str, Any]) -> bool:
    """If code beside the evidence shows this call: the whole function, or of a long one the lines around the call."""
    text = entry.get("text")
    return isinstance(text, str) and text != side_context.NO_ROOM and entry.get("path") == caller["path"] \
        and list(entry.get("lines") or ()) == list(caller["lines"]) \
        and (entry.get("call_line") == caller["line"] or side_context.CUT_ENDS not in text)


def given_callers(packages: Iterable[Mapping[str, Any]], transcript: Iterable[Mapping[str, Any]] = (),
                  view: Mapping[str, Any] | None = None) -> dict[str, dict[str, list[str]]]:
    """By row and question, the calls of its known callers whose code a request has.

    ``view`` is what the request holds of the packages, which can be less than they do, and ``transcript`` what was read
    since. A question without known callers isn't in the answer.
    """
    transcript = list(transcript)
    read = [record for turn in transcript for record in turn.get("evidence", ()) if "excerpt" in record]
    beside = [entry for turn in transcript for entry in turn.get("definitions", ())]
    rows = {row["row_id"]: row for row in view["packages"]} if view else {}
    found: dict[str, dict[str, list[str]]] = {}
    for package in packages:
        if not package.get(KNOWN_CALLERS):
            continue
        records = {record.get("evidence_id"): record for record in package["evidence_references"]}
        row = rows.get(package["row_id"], {}) if view else package
        sent = [view["evidence"][identity] for identity in row.get("evidence_ids", ())] if view else records.values()
        for item in package["proof_obligations"]:
            asked = [identity for identity in item.get("evidence_ids", ()) if identity in package[KNOWN_CALLERS]]
            for identity in asked:
                name = (records.get(identity, {}).get("source_subject") or {}).get("name")
                own = [entry for entry in (row.get("call_context") or {}).get("context", ())
                       if identity in entry["primary_evidence_ids"]]
                own += [entry for entry in beside
                        if name in entry.get("asked", ()) or identity in entry.get("primary_evidence_ids", ())]
                places = found.setdefault(package["row_id"], {}).setdefault(item["obligation_id"], [])
                places += [place for known in package[KNOWN_CALLERS][identity] for caller in known["callers"]
                           if "lines" in caller and (place := place_of(caller)) not in places
                           and (any(covers(record, caller["path"], caller["lines"]) for record in (*sent, *read))
                                or any(shows(entry, caller) for entry in own))]
    return found


def code_of(caller: Mapping[str, Any], source_of: Callable[[str], SourceText | None],
            hide: Callable[[str], str]) -> dict[str, Any] | None:
    """The code of one caller, as an entry beside the evidence."""
    if "lines" not in caller or (source := source_of(caller["identity"])) is None \
            or source.sha256 != caller["file_sha256"]:
        return None
    first, last = caller["lines"]
    text = hide("\n".join(source.lines[first - 1:last]))
    if len(text) > _WHOLE:
        text = side_context.excerpt(source.lines, first, last, caller["line"], hide=hide)
    return {"kind": side_context.CALL, "relation": "caller", "name": caller["name"], "path": caller["path"],
            "lines": list(caller["lines"]), "match": caller["match"], "call_line": caller["line"],
            **{key: caller[key] for key in ("reason", "call", "builds", "toward") if key in caller}, "text": text}


def listed(known: Mapping[str, Any], given: Callable[[Mapping[str, Any]], bool]) -> dict[str, Any]:
    """The list of the callers. ``given`` says if the code of one is in the request."""
    lines = [f"{caller['path']}:{caller['line']} {caller['name']}{_marks(caller, given(caller))}"
             for caller in known["callers"]]
    if len(lines) > _MAX_LISTED:
        lines[_MAX_LISTED:] = [f"[{len(lines) - _MAX_LISTED} more]"]
    because = [*known["because"], *([f"{known['possible']} of these calls are only possible"] if known["possible"] else [])]
    return {"kind": KNOWN_CALLERS, "name": known["name"], "complete": known["complete"], "builds": known["builds"],
            **({"because": because} if because else {}), **({"limits": known["limits"]} if known["limits"] else {}),
            "text": "\n".join(lines) or "[none]"}


def _marks(caller: Mapping[str, Any], given: bool) -> str:
    words = [*([] if caller["match"] == "exact" else [f"possible, {caller.get('call', 'not established')}"]),
             *([f"by way of {', '.join(caller['toward'])}"] if "toward" in caller else []), *([] if given else ["not given"])]
    return f" [{', '.join(words)}]" if words else ""
