"""Who calls an asked function, as far as the run knows, for an answer that names callers as missing.

A package keeps this unsent. An answer that is undecided for want of callers gets the code of the known ones, and a list
that says if these are all. "All" means: every known call is made by name, the code of every caller can be shown, and no
program store has a gap that concerns this function. What a store lacks for its program as a whole stays a limitation.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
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
