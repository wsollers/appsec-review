"""Code that an answer names, from anywhere in the reviewed source.

What an answer calls missing is often defined in a file that is not on the list of its request: the component's files, the
headers that they include, the functions that known calls lead to. It is found by its name here. A name proves no
call, so each entry says how it was found, and one of several that can be meant is marked as only possible unless all of
them are given.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from os.path import commonprefix
import re
from typing import Any

from appsec_review.machine_faults import raise_machine_fault

from . import side_context
from .macros import MAX_PLACES, conditions_at, in_files
from .read_focus import SourceText, simple_name
from .subject_selection import C_CPP
from .whole_source import ONE_OF, Place, WholeSource, choose, fits

NAMED_CODE = "named_code"
QUEUED_WORK = "queued_work"
MEMBER_USES = "member_uses"
SWITCH = "switch"
KINDS = frozenset({NAMED_CODE, QUEUED_WORK})  # those of which one marked `possible` carries no pass
POSSIBLE_GAP = "the answer relies on code that was only given as possibly what is meant: "
DECLARED_ONLY = "declared"
MAX_NAMES = 12  # looked for, per answer
MAX_LINES = 150  # of one definition, before it is sent in part
_MOST_OF_SEVERAL = 3

side_context.register(NAMED_CODE, (
    " A `named_code` entry is where the reviewed source defines a name that an answer used. It was looked for by its name in "
    "every file, so it does not show that the asked function reaches it: compare the class and the arguments with the use. "
    "`found_as` says what it is: `named` the only definition in the class that the answer gave, `in_base_class` the one "
    "in a base of that class, `only_definition` the only one with this name, `one_of_several` one of `one_of` that can be "
    "meant, and `declared` a declaration, without its body. `other_places` have more definitions that are not given. An "
    "answer that something is safe has to hold for every one that can be meant."),
    possible=lambda entry: entry.get("match") == "possible")

_QUALIFIED = re.compile(r"(?<![\w:])([A-Za-z_]\w*(?:::~?[A-Za-z_]\w*)+)")
_FILE_ENDS = r"\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|inl|py|cs|java|js|ts|txt|md|json|xml|vcxproj)\b"


def wanted(said: str, names: Iterable[str], known: Iterable[str]) -> list[str]:
    """What to look for: each name with the class that the answer gives it, without what the request has (``known``)."""
    text = without_files(said)
    known = list(known)
    classes = [name for name in dict.fromkeys(_QUALIFIED.findall(text)) if not name.startswith("std::")
               and not any("::" in other and fits(other, name) for other in known)]
    # A class before a name is what the name is looked for with, not one more name.
    held = {simple_name(name) for name in (*classes, *known)} | {part for name in classes for part in name.split("::")[:-1]}
    alone = sorted((found.start(), name) for name in set(names) - held if not is_a_word(name)
                   and (found := re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text)))
    return [*classes, *(name for _, name in alone)][:MAX_NAMES]


def without_files(said: str) -> str:
    return re.sub(rf"[\w./\\-]*\w{_FILE_ENDS}", " ", said)


def is_a_word(name: str) -> bool:
    """A name that a sentence can have without meaning code."""
    return "_" not in name.strip("_") and not any(char.isupper() for char in name[1:])


def entries(whole: WholeSource, names: Iterable[str], *, own: str, path: str, listed: Iterable[str],
            held: Iterable[tuple[Any, ...]], hide: Callable[[str], str]) -> list[dict[str, Any]]:
    """The definitions of these names; ``own`` is the class of the asked function and ``path`` its file.

    Code in the ``listed`` files is left to the lookups, which make it evidence, and what the request ``held`` is not given
    again. Both count when it is said how many there are.
    """
    listed = set(listed)
    held = [(place[0], place[1], place[2]) for place in held if len(place) == 3 and all(type(line) is int for line in place[1:])]
    found: list[dict[str, Any]] = []
    for name in names:
        chosen = choose(whole, name, own)
        if chosen is None:
            macros = of_macro(whole, name, hide)
            found += macros
            holder = name.rpartition("::")[0] or own
            if not macros and holder:
                found += [definition(whole, place, name, hide, found_as=DECLARED_ONLY) for place in whole.declared(holder, simple_name(name))
                          if place.identity not in listed and not _has(held, place)]
            continue
        places = sorted(chosen.places, key=lambda place: -len(commonprefix([place.path, path])))
        new = [place for place in places if place.identity not in listed and not _has(held, place)]
        given = new[:_MOST_OF_SEVERAL]
        others = [place for place in (*places, *chosen.others) if place not in given]
        several = chosen.match == ONE_OF
        unseen = [place for place in others if not _has(held, place)]
        found += [entry for place in given if (entry := definition(
            whole, place, name, hide, found_as=chosen.match,
            **({"one_of": len(places) + len(chosen.others)} if several and len(places) + len(chosen.others) > 1 else {}),
            **({"match": "possible"} if several and (unseen or not chosen.complete) else {}),
            **({"other_places": [{"path": other.path, "line": other.lines[0]} for other in others[:MAX_PLACES]]} if others else {}),
            **({"further_places": len(others) - MAX_PLACES} if len(others) > MAX_PLACES else {}))) is not None]
        held += [(entry["path"], *entry["lines"]) for entry in found if "lines" in entry]
    return [entry for entry in found if entry is not None]


def _has(held: Iterable[tuple[str, int, int]], place: Place) -> bool:
    return any(path == place.path and first <= place.lines[0] and place.lines[1] <= last for path, first, last in held)


def _open(whole: WholeSource, identity: str) -> SourceText | None:
    try:
        return whole.source(identity)
    except (ValueError, OSError, UnicodeError) as exc:
        raise_machine_fault(exc)
        return None


def definition(whole: WholeSource, place: Place, name: str, hide: Callable[[str], str], **about: Any) -> dict[str, Any] | None:
    if (source := _open(whole, place.identity)) is None:
        return None
    inside = conditions_at("\n".join(source.lines), place.lines[0]) if source.language == C_CPP else []
    return {"kind": NAMED_CODE, "name": place.name, **({"looked_for": name} if not fits(place.name, name) else {}),
            "path": place.path, "lines": list(place.lines), **about,
            **({"conditions": [*map(hide, inside)]} if inside else {}),
            "text": side_context.excerpt(source.lines, *place.lines, hide=hide, most=MAX_LINES)}


def of_macro(whole: WholeSource, name: str, hide: Callable[[str], str]) -> list[dict[str, Any]]:
    """The macro of this name, with the definitions of every file that has one."""
    texts = {source.path: "\n".join(source.lines) for identity in whole.look(name).macros
             if (source := _open(whole, identity)) is not None}
    return in_files(texts, [simple_name(name)], hide) if texts else []


def shown(context: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [entry for entry in context if entry.get("kind") in {*KINDS, MEMBER_USES, SWITCH}]


def only_possible(given: Iterable[Mapping[str, Any]], primaries: Sequence[str]) -> list[str]:
    """The names for which the question about this code got what is only possibly meant."""
    return sorted({simple_name(entry["name"]) for entry in given if side_context.is_possible(entry)
                   and set(primaries) & set(entry.get("primary_evidence_ids", ()))})


def rests_on_possible(names: Iterable[str], rationale: str, asked: str) -> list[str]:
    """Those of these names that a rationale uses. That of the asked function itself is no sign of another one."""
    return [name for name in names if name != simple_name(asked) and re.search(rf"(?<![\w~]){re.escape(name)}(?!\w)", rationale)]
