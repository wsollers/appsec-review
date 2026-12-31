"""Source an unverified answer calls missing although it is on the request's own list and was never read.

"The callers are missing" is no reason for `cannot_verify` while they can be read. The names in such an answer are
looked for in the files the request may read: definitions of the functions and types it names, functions that call
the asked one if it speaks of callers, and files it names. Nothing is guessed: a name without a match in these files
gives no lookup. An answer that only refuses the work names nothing: its question goes to another model.

Many classes can have a function of one name. The one that established calls lead to from the asked function comes
first, then the one of the class that the answer names. A function of another class is read only when there is no better
match, so that it never takes the place of the one that is missing. What is looked for and not found is said in the answer.

A macro, constant, type or small function is often defined in a header that is on no list. For C and C++ the files that
the asked function's file includes are searched too, as the builds recorded it. What they define is given as plain
lines beside the evidence. A macro is given with the possible definitions that the reviewed builds hold, never as a
line of one file: that line would look like the one in force.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from types import MappingProxyType
from typing import Any

from appsec_review.inference.cyber_filter import is_refused_answer
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.storage import canonical_json

from . import member_uses, named_code, queued, side_context, switches
from .c_subjects import blank
from .call_context import REACHED
from .evidence import redact
from .known_callers import (
    CODE_BYTES, KNOWN_CALLERS, MAX_CODE, SPEAKS_OF_CALLERS, code_of, given_callers, listed as list_of, place_of, shows,
)
from .macros import MAX_PLACES, conditions_at, in_files, of_index
from .read_focus import ReadFocus, SourceText, simple_name, subtract
from .subject_selection import C_CPP
from .whole_source import FUNCTION, Place, WholeSource

MAX_LOOKUPS = 8
MAX_FOLLOW_UPS = 2  # turns that one answer gets to read what it calls missing
MAX_FILES = 256  # searched: every file that a part may read, so that none is called missing unsearched
MAX_DEFINITIONS, MAX_DEFINITION_BYTES = 10, 16_000  # given from outside the readable files in one turn
_AROUND_DEFINITIONS, _AROUND_BYTES = 6, 6_000  # the same without a search of the whole source
FEW_CALLERS = 3  # are given whatever the answer says is missing
MAX_UNSENT = 12  # and those only named, because there is no room for more
_SMALL, _STATEMENT_LINES = 20, 12
DEFINITION = "definition"
side_context.register(DEFINITION, (
    " A `definition` is where a name is defined in a file that the asked function's file includes, or in the source "
    "beside such a header. `conditions` are the preprocessor conditions around it. `also_defined_at` are places elsewhere "
    "in the reviewed source that define a constant of that name, and `further_places` how many more there are. When a "
    "name has several definitions, builds can differ: do not assume which one is in force."))
READ_FIRST = ("An answer named source as missing that this request may read, and it had not been read. It is given "
              "below. Answer every obligation in scope again, from all the source you have now.")

NOT_FOUND = "looked for in the whole reviewed source and not defined there: "
NOT_UNDERSTOOD = "used in the reviewed source in a form not understood, so that it is open if it is defined there: "
MAX_NOT_FOUND = 4  # names, per answer
_EXACT, _SAME_CLASS, _BY_NAME, _NAMESAKE = range(4)  # how well a definition fits a name in an answer, best first

_QUALIFIED = re.compile(r"\b([A-Za-z_]\w*(?:::~?[A-Za-z_]\w*)+)")
_CALLED = re.compile(r"\b((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)\(")
_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_MARKED = re.compile(r"[`'\"]((?:\w+(?:::|\.))*[A-Za-z_]\w*)(?:\(\))?[`'\"]|\b([A-Za-z_]\w*)\s*\(")
_FILE = re.compile(r"\w\.[A-Za-z]\w*")
_SAID_MISSING = re.compile(r"(?i)\b(?:not|never|without|missing|absent|unresolved|unknown|unclear|undefined|omitted|"
                           r"lacks?|lacking|needs?|needed|requires?|required|cannot|can't|isn't|aren't|wasn't)\b")
_SENTENCE = re.compile(r"(?<=[.;])\s+|\n")
_CALLERS = re.compile(r"\b(?:callers?|call[ -]?sites?|called (?:by|from)|calling (?:code|functions?))\b", re.I)


@dataclass(frozen=True, slots=True)
class Missing:
    """What there is to read before an answer that calls source missing counts."""

    requests: list[dict[str, Any]]
    definitions: list[dict[str, Any]]  # entries for `side_context`, each with the `obligation_ids` it is for

    def __bool__(self) -> bool:
        return bool(self.requests or self.definitions)

    def note(self) -> dict[str, Any]:
        """The transcript entry that goes before what is read."""
        if not self.definitions:
            return {"read_first": READ_FIRST}
        shown = [{key: value for key, value in item.items() if key not in _BOOKKEEPING} for item in self.definitions]
        return {"read_first": READ_FIRST, "definitions": shown, "definitions_rule": side_context.rule(
            shown, questions="the questions about the functions that its `asked` names")}


_BOOKKEEPING = frozenset({"obligation_ids", "primary_evidence_ids", "component_id"})


def missing_source(proposal: Mapping[str, Any], packages: Sequence[Mapping[str, Any]],
                   sent: Iterable[Mapping[str, Any]], transcript: Sequence[Mapping[str, Any]],
                   identities: Iterable[str], *, open_source: Callable[[str], SourceText],
                   most: int, max_lines: int) -> list[dict[str, Any]]:
    """The lookups for what the `cannot_verify` answers of this proposal name, at most `most`."""
    subjects = {(package["row_id"], item["obligation_id"]): str((item.get("subject") or {}).get("name") or "")
                for package in packages for item in package["proof_obligations"] if item.get("supported")}
    # Known callers come with the definitions. A search in the text for a common name finds calls of other functions.
    known = {(package["row_id"], item["obligation_id"]) for package in packages for item in package["proof_obligations"]
             if any("lines" in caller for identity in item.get("evidence_ids", ())
                    for entry in package.get(KNOWN_CALLERS, {}).get(identity, ()) for caller in entry["callers"])}
    texts, needed, asked, own = [], [], set(), set()
    for row, item in _undecided(proposal):
        texts.append(_said(item))
        needed.append(_said_missing(item))
        if subject := subjects.get((row["row_id"], item["obligation_id"])):
            own.add(_class_of(subject))
            if _CALLERS.search(texts[-1]) and (row["row_id"], item["obligation_id"]) not in known:
                asked.add(simple_name(subject))
    said, limit = "\n".join(texts), min(most, MAX_LOOKUPS)
    names, missing, classes = _named(said), _named("\n".join(needed)), _classes(said)
    if limit < 1 or not (names or asked or _FILE.search(said)):
        return []
    focus = ReadFocus.of(packages, [*transcript, {"evidence": list(sent)}])
    allowed = _own_files_first(packages, identities)
    # How much each lookup is needed: what an answer calls missing first, then the best match, nearest file first.
    found: list[tuple[bool, int, str, tuple[str, str], dict[str, Any], tuple[int, int] | None]] = []
    for entry in _reached(packages, names, classes):
        if entry["identity"] in allowed:
            short = simple_name(entry["name"])
            found.append((short not in missing, _EXACT, short, (entry["path"], entry["file_sha256"]),
                          {"source_identity": entry["identity"]}, tuple(entry["lines"])))
    for identity in allowed[:MAX_FILES]:
        try:
            source = open_source(identity)
        except ValueError:
            continue
        place, request = (source.path, source.sha256), {"source_identity": identity}
        spans = _ranked(source, names, asked, classes, own)
        if not spans and place not in focus.given and _names_file(said, source.path):
            found.append((False, _BY_NAME, "", place, request, None))
        found += [(bool(short) and short not in missing, rank, short, place, request, span) for rank, short, span in spans]
    better = {(short, rank) for _, rank, short, *_ in found if short}
    requests: list[dict[str, Any]] = []
    for _, rank, short, place, request, span in sorted(found, key=lambda item: item[:2]):
        if len(requests) >= limit:
            break
        if rank == _NAMESAKE and any((short, other) in better for other in range(_NAMESAKE)):
            continue
        if span is None:
            requests.append({**request, "locator": None})
        elif left := subtract(span, focus.given.setdefault(place, [])):
            first = left[0][0]
            last = min(span[1], first + max_lines - 1)
            requests.append({**request, "locator": {"lines": [first, last]}})
            focus.given[place].append((first, last))
    return requests


def missing_definitions(proposal: Mapping[str, Any], packages: Sequence[Mapping[str, Any]],
                        definitions: Mapping[str, Any] | None, *, open_source: Callable[[str], SourceText],
                        listed: Iterable[str], transcript: Sequence[Mapping[str, Any]] = (),
                        given: Mapping[str, Mapping[str, Sequence[str]]] | None = None,
                        whole: WholeSource | None = None) -> list[dict[str, Any]]:
    """What the files around each unanswered function define of the names that its answer calls missing.

    ``definitions`` is the macro table of the run with its ``files`` and, per path, the numbers of those ``around`` it.
    The ``listed`` files are left to the lookups, which give evidence that can be cited. A function of another
    component that established calls lead to is given too: it cannot be read as evidence of this one. An answer that
    speaks of callers gets the known ones that it had not been given, and if these are all; one about a function with only
    a few gets them in any case. One that speaks of later work gets what can do it, see `queued`. ``given`` holds those that it
    had, see ``given_callers``. What is still missing then is looked for in the ``whole`` reviewed source. Without it the
    result is what the runs before it gave, byte for byte: their paid answers fit only the same requests.
    """
    given = given_callers(packages, transcript) if given is None else given
    definitions = definitions or {}
    most, most_bytes = (MAX_DEFINITIONS, MAX_DEFINITION_BYTES) if whole else (_AROUND_DEFINITIONS, _AROUND_BYTES)
    readable = _own_files_first(packages, listed)[:MAX_FILES]
    answers = {(row["row_id"], item["obligation_id"]): item for row, item in _undecided(proposal)}
    listed, found, unsent, size = set(listed), [], [], 0
    callers: list[dict[str, Any]] = []
    more: dict[tuple[str, str, str, str], list[str]] = {}
    before = [entry for turn in transcript for entry in turn.get("definitions", ())]
    read = [record for turn in transcript for record in turn.get("evidence", ()) if record.get("source_subject")]
    sources: dict[str, SourceText | None] = {}

    def source_of(identity: str) -> SourceText | None:
        if identity not in sources:
            try:
                sources[identity] = open_source(identity)
            except ValueError as exc:
                raise_machine_fault(exc)  # A lookup that failed through the disk is such an error too.
                sources[identity] = None
        return sources[identity]

    for package in packages:
        records = {record.get("evidence_id"): record for record in package["evidence_references"]}
        known = {simple_name(str((record.get("source_subject") or {}).get("name") or "")) for record in records.values()}
        beside = (package.get("call_context") or {}).get("context", ())
        for item in package["proof_obligations"]:
            answer = answers.get((package["row_id"], item["obligation_id"]))
            record = next((records[identity] for identity in item.get("evidence_ids", ()) if identity in records
                           and (records[identity].get("source_subject") or {}).get("language") == C_CPP), None)
            if answer is None or record is None:
                continue
            said, function = _said_missing(answer), str(record["source_subject"].get("name") or "")
            names, classes, own = _named(said), _classes(said), _class_of(function)
            behind = _behind([{"proof_obligations": [item], REACHED: package.get(REACHED, {})}], names, classes, source_of,
                             most=named_code.MAX_LINES if whole else side_context.MAX_WHOLE_LINES)
            names -= known
            held = {_place(entry) for entry in (
                *(entry for entry in beside if record["evidence_id"] in entry["primary_evidence_ids"]),
                *(entry for entry in before if function in entry.get("asked", ())))
                    if entry.get("text") != side_context.NO_ROOM and not (whole and entry.get("definitions") == [])}
            only_named = {_place(entry) for entry in before if function in entry.get("asked", ())}
            path = record["reference"]["locator"]["path"]
            entries = _macros(names, path, definitions.get("used", {}).get(record["evidence_id"], {}), definitions,
                              [record["reference"]["source_identity"], *readable], source_of) if names else []
            entries += _defined_around(names - {simple_name(entry["name"]) for entry in (*entries, *behind) if "name" in entry},
                                       path, definitions, listed, source_of, classes, own)
            if whole is not None:
                macros = {entry["name"] for entry in entries if "definitions" in entry}
                # What another function was given is given again, so that its entry also counts for the answer about this one.
                mine = [*(entry for entry in beside if record["evidence_id"] in entry["primary_evidence_ids"]),
                        *(entry for entry in before if function in entry.get("asked", ()))]
                has = [*(str((one.get("source_subject") or {}).get("name") or "") for one in (*records.values(), *read)),
                       *(entry["name"] for entry in (*behind, *mine) if entry.get("name") and entry.get("text")
                         and "not_looked_for" not in entry), *macros]
                entries += named_code.entries(
                    whole, named_code.wanted(said, _named(said), has), own=own, path=path, listed=listed, hide=_hide,
                    held=[*held, *map(_place, (*behind, *entries))])
                source, subject = source_of(record["reference"]["source_identity"]), record["source_subject"]
                first, last = record["reference"]["locator"]["lines"]
                lines = subject.get("first", first), subject.get("last", last)
                if source and member_uses.releases(item):
                    released = member_uses.entries(whole, Place(
                        function, FUNCTION, record["reference"]["source_identity"], source.path, lines), hide=_hide)
                    shown = {(entry["name"], entry["path"]) for entry in released}  # with the declaration
                    entries = [*released, *(entry for entry in entries if (entry.get("name"), entry.get("path")) not in shown)]
                if source:
                    own_text = "\n".join(source.lines[lines[0] - 1:lines[1]])
                    decided = switches.entries(whole, [own_text, *(
                        entry["text"] for entry in (*behind, *entries, *before, *beside) if entry.get("text"))],
                        said=_said(answer), names=_named(_said(answer)), own=own, hide=_hide)
                    shown = {(entry["name"], entry.get("path")) for entry in decided if switches.has_code(entry)}
                    entries = [*decided, *(entry for entry in entries if (entry.get("name"), entry.get("path")) not in shown)]
                if source and queued.SPEAKS_OF_LATER.search(_said(answer)):
                    called = [entry for entry in (*behind, *entries, *before, *beside) if entry.get("text")
                              and entry["kind"] in {DEFINITION, side_context.CALL, named_code.NAMED_CODE}
                              and entry.get("relation") != "caller"]
                    entries = [*queued.entries(whole, [
                        (function, own_text),
                        *((entry.get("name", ""), entry["text"]) for entry in called)],
                        asked=Place(function, FUNCTION, source.path, source.path, lines), said=said, hide=_hide), *entries]
            had = given.get(package["row_id"], {}).get(item["obligation_id"], ())
            if SPEAKS_OF_CALLERS.search(_said(answer)) or whole and _misses_one_of_few(package, record["evidence_id"], had):
                _add_callers(callers, package, item, record, function, had, [
                    entry["name"] for entry in before if entry["kind"] == KNOWN_CALLERS and function in entry.get("asked", ())],
                             source_of)
            for entry in (*behind, *entries):
                length = side_context.length(entry)
                if _place(entry) in held:
                    continue
                held.add(_place(entry))
                component_id = package["component"]["component_id"]
                same = next((other for other in found if _place(other) == _place(entry)
                             and other["component_id"] == component_id
                             and (other.get("text") == side_context.NO_ROOM) == (entry.get("text") == side_context.NO_ROOM)), None)
                if same is not None:
                    for key, value in (("asked", function), ("primary_evidence_ids", record["evidence_id"]),
                                       ("obligation_ids", item["obligation_id"])):
                        if value not in same[key]:
                            same[key].append(value)
                elif len(found) < most and size + length <= most_bytes:
                    size += length
                    found.append({**entry, "asked": [function], "component_id": component_id,
                                  "primary_evidence_ids": [record["evidence_id"]],
                                  "obligation_ids": [item["obligation_id"]]})
                elif whole and _place(side_context.only_named(entry)) in only_named:
                    continue  # It was named before, and there is still no room for it.
                elif len(unsent) < MAX_UNSENT:
                    unsent.append({**side_context.only_named(entry), **({"bytes": length} if whole else {}),
                                   "asked": [function], "component_id": component_id,
                                   "primary_evidence_ids": [record["evidence_id"]],
                                   "obligation_ids": [item["obligation_id"]]})
                elif whole:
                    more.setdefault((function, component_id, record["evidence_id"], item["obligation_id"]), []).append(
                        f"{entry.get('name', named_code.UNNAMED)} at {entry['path']}:{entry['lines'][0]}" if entry.get("lines")
                        else str(entry["name"]))
    unsent += [{"kind": named_code.NAMED_CODE, "name": names[0].partition(" at ")[0], "match": "possible", "also_not_shown": names,
                "text": side_context.NO_ROOM, "asked": [function], "component_id": component_id,
                "primary_evidence_ids": [evidence_id], "obligation_ids": [obligation_id]}
               for (function, component_id, evidence_id, obligation_id), names in more.items()]
    return [*found, *unsent, *callers] if whole or found or callers else []


def _misses_one_of_few(package: Mapping[str, Any], evidence_id: str, had: Iterable[str]) -> bool:
    """If the function has so few known calls that each answer about it can have them all, and one was not given."""
    direct = [caller for known in package.get(KNOWN_CALLERS, {}).get(evidence_id, ()) if not known.get("above")
              for caller in known["callers"]]
    return len(direct) <= FEW_CALLERS and any("lines" in caller and place_of(caller) not in had for caller in direct)


def _add_callers(found: list[dict[str, Any]], package: Mapping[str, Any], item: Mapping[str, Any],
                 record: Mapping[str, Any], function: str, had: Iterable[str], listed: Iterable[str],
                 source_of: Callable[[str], SourceText | None]) -> None:
    """The code of the known callers that the request had not, the nearest first, then for each function if they are all.

    One caller of many asked functions, such as a dispatcher, is given once.
    """
    component_id = package["component"]["component_id"]
    own = {"asked": function, "primary_evidence_ids": record["evidence_id"], "obligation_ids": item["obligation_id"]}

    def shown(caller: Mapping[str, Any]) -> bool:
        return "lines" in caller and (place_of(caller) in had or _given(caller) is not None)

    def _given(caller: Mapping[str, Any]) -> dict[str, Any] | None:
        return next((entry for entry in found if entry["kind"] == side_context.CALL
                     and entry["component_id"] == component_id and shows(entry, caller)), None)

    def add(entry: dict[str, Any]) -> None:
        found.append({**entry, "component_id": component_id, **{key: [value] for key, value in own.items()}})

    new = False
    for known in package.get(KNOWN_CALLERS, {}).get(record["evidence_id"], ()):
        if above := known.get("above"):
            if new:
                break  # What calls the callers is for an answer that has seen all of these.
        for caller in known["callers"]:
            if "lines" not in caller:
                continue
            if (same := _given(caller)) is not None:
                if same.get("toward") != caller.get("toward"):
                    same.pop("toward", None)  # Its `reason` still says that it is not a call by name.
                for key, value in own.items():
                    if value not in same[key]:
                        same[key].append(value)
                new = True
            elif not shown(caller) and (entry := code_of(
                    {**caller, "toward": [known["name"]]} if above else caller, source_of, _hide)) is not None:
                code = [side_context.length(other) for other in found if other["kind"] == side_context.CALL]
                if len(code) < MAX_CODE and sum(code) + side_context.length(entry) <= CODE_BYTES:
                    add(entry)
                    new = True
        if new or known["complete"] and known["name"] not in listed:
            add(list_of(known, shown))


def with_not_found(proposal: Mapping[str, Any], packages: Sequence[Mapping[str, Any]],
                   transcript: Sequence[Mapping[str, Any]], whole: WholeSource | None, *,
                   max_items: int, max_chars: int) -> dict[str, Any]:
    """The proposal, its undecided answers saying which functions they call missing are not in the reviewed source.

    Only a search of the ``whole`` source that nothing cut short can say so. Without one nothing is added.
    """
    if whole is None:
        return dict(proposal)
    owners = {(package["row_id"], item["obligation_id"]): package
              for package in packages for item in package["proof_obligations"]}
    given = [str((record.get("source_subject") or {}).get("name") or "") for turn in transcript
             for record in turn.get("evidence", ())]
    given += [str(entry.get("name") or "") for turn in transcript for entry in turn.get("definitions", ())]

    def known(name: str, package: Mapping[str, Any]) -> bool:
        short, classes = simple_name(name), _classes(name)
        subjects = [str((record.get("source_subject") or {}).get("name") or "") for record in package["evidence_references"]]
        subjects += [str(entry.get("name") or "") for entry in (package.get("call_context") or {}).get("context", ())]
        return any(simple_name(subject) == short and _fit(subject, classes, set()) != _NAMESAKE
                   for subject in (*subjects, *given)) or bool(_reached([package], {short}, classes))

    results = []
    for row in proposal["results"]:
        obligations = []
        for item in row["obligations"]:
            package = owners.get((row["row_id"], item["obligation_id"]))
            if package and item["outcome"] == "cannot_verify" and not is_refused_answer(item):
                said = named_code.without_files(_said_missing(item))
                names = [name for name in dict.fromkeys((*_QUALIFIED.findall(said), *_CALLED.findall(said)))
                         if not name.startswith("std::") and ("::" in name or not named_code.is_a_word(name))]
                names = [name for name in names if not any(other.endswith(f"::{name}") for other in names)]
                names = [name for name in names[:4 * MAX_NOT_FOUND] if not known(name, package)]
                for note, applies in ((NOT_FOUND, whole.nowhere), (NOT_UNDERSTOOD, whole.only_unclear)):
                    if (noted := list(filter(applies, names))) and len(item["limitations"]) < max_items:
                        text = note + ", ".join(noted[:MAX_NOT_FOUND]) + (
                            f" and {len(noted) - MAX_NOT_FOUND} more" if len(noted) > MAX_NOT_FOUND else "")
                        item = {**item, "limitations": [*item["limitations"], text[:max_chars]]}
            obligations.append(item)
        results.append({**row, "obligations": obligations})
    return {**proposal, "results": results}


def _own_files_first(packages: Sequence[Mapping[str, Any]], identities: Iterable[str]) -> list[str]:
    """The files that a request may read, those of the asked functions before the others."""
    listed = dict.fromkeys(identities)
    own = {str(record["reference"].get("source_identity")): None for package in packages
           for item in package["proof_obligations"] for record in package["evidence_references"]
           if record.get("evidence_id") in item.get("evidence_ids", ())}
    return [*(identity for identity in own if identity in listed), *(identity for identity in listed if identity not in own)]


def _undecided(proposal: Mapping[str, Any]) -> list[tuple[Mapping[str, Any], Mapping[str, Any]]]:
    return [(row, item) for row in proposal["results"] for item in row["obligations"]
            if item["outcome"] == "cannot_verify" and not is_refused_answer(item)]


def _open_points(item: Mapping[str, Any]) -> list[str]:
    return [*map(str, (*item["evidence_requests"], *item["limitations"], *item.get("assumptions", ())))]


def _said(item: Mapping[str, Any]) -> str:
    return "\n".join((item["rationale"], *_open_points(item)))


def _said_missing(item: Mapping[str, Any]) -> str:
    """What the answer asks for or leaves open, without the sentences that only describe what it read."""
    return "\n".join((*(part for part in _SENTENCE.split(item["rationale"]) if _SAID_MISSING.search(part)),
                      *_open_points(item)))


def _names_file(said: str, path: str) -> bool:
    return bool(re.search(rf"(?<![\w.-]){re.escape(PurePosixPath(path).name)}(?![\w-])", said))


def _class_of(name: str) -> str:
    return name.rpartition("::")[0]


def _classes(text: str) -> dict[str, set[str]]:
    """The classes or namespaces that a text gives with a name."""
    found: dict[str, set[str]] = {}
    for name in _QUALIFIED.findall(text):
        found.setdefault(simple_name(name), set()).add(_class_of(name))
    return found


def _fit(name: str, classes: Mapping[str, set[str]], own: set[str]) -> int:
    """How well a definition fits what an answer says about its name; ``own`` are the classes of the asked functions."""
    holder, wanted = _class_of(name), classes.get(simple_name(name))
    if not holder:
        return _BY_NAME
    if wanted:
        return _SAME_CLASS if any(f"::{holder}".endswith(f"::{other}") or f"::{other}".endswith(f"::{holder}")
                                  for other in wanted) else _NAMESAKE
    return _SAME_CLASS if holder in own else _BY_NAME


def _reached(packages: Sequence[Mapping[str, Any]], names: set[str],
             classes: Mapping[str, set[str]]) -> list[Mapping[str, Any]]:
    """The named functions that established calls lead to from the asked ones."""
    found = {(entry["path"], *entry["lines"]): entry for package in packages for item in package["proof_obligations"]
             for identity in item.get("evidence_ids", ()) for entry in package.get(REACHED, {}).get(identity, ())
             if simple_name(entry["name"]) in names and _fit(entry["name"], classes, set()) != _NAMESAKE}
    return sorted(found.values(), key=lambda entry: len(entry.get("through", ())))


def _behind(packages: Sequence[Mapping[str, Any]], names: set[str], classes: Mapping[str, set[str]],
            source_of: Callable[[str], SourceText | None], *, most: int) -> list[dict[str, Any]]:
    """The code of the named functions that established calls lead to and that are no evidence of this component."""
    found = []
    for entry in _reached(packages, names, classes):
        if entry["readable"] or (source := source_of(entry["identity"])) is None or source.sha256 != entry["file_sha256"]:
            continue
        found.append({"kind": side_context.CALL, "relation": "callee", "name": entry["name"], "path": entry["path"],
                      "lines": list(entry["lines"]), "match": "exact",
                      **{key: entry[key] for key in ("through", "builds") if key in entry},
                      "text": side_context.excerpt(source.lines, *entry["lines"], hide=_hide, most=most)})
    return found


def _place(entry: Mapping[str, Any]) -> tuple[Any, ...]:
    if entry["kind"] == named_code.SWITCH:
        return entry["kind"], entry["name"]  # Said again of a definition that the request has: the kind is what is new.
    if "definitions" in entry:
        return entry["kind"], entry["name"], canonical_json(entry["definitions"])
    if "path" not in entry or entry["kind"] == named_code.MEMBER_USES:
        return entry["kind"], entry.get("name"), entry.get("text")
    return entry["path"], *(entry.get("lines") or ())


def _macros(names: set[str], path: str, used: Mapping[str, Sequence[str]], definitions: Mapping[str, Any],
            readable: Sequence[str], source_of: Callable[[str], SourceText | None]) -> list[dict[str, Any]]:
    """The named macros, with every definition the run found: those of the function first, then those of its builds.

    A macro that is only in files outside the recorded builds is looked for in the files this request may read.
    """
    files = definitions.get("files", ())
    around = [files[number] for number in definitions.get("around", {}).get(path, ())]
    near = {source.path for identity in around if (source := source_of(identity)) is not None}
    found: list[dict[str, Any]] = []
    rest: list[str] = []
    for name in sorted(names):
        entries = [definitions["entries"][key] for key in used.get(name, ())]
        full = of_index(definitions, path, name, near)
        if entries:
            found += [full if full and entry.get("not_followed") else entry for entry in entries]
        elif full:
            found.append(full)
        else:
            rest.append(name)
    texts: dict[str, str] = {}
    if rest:
        defines = re.compile(rf"(?m)^[ \t]*#[ \t]*define[ \t]+(?:{'|'.join(map(re.escape, rest))})\b")
        for identity in dict.fromkeys([*readable, *around]):
            if ((source := source_of(identity)) is not None and source.language == C_CPP
                    and defines.search(text := "\n".join(source.lines))):
                texts[source.path] = text
    return [*found, *(in_files(texts, rest, _hide) if texts else ())]


def _defined_around(names: set[str], path: str, definitions: Mapping[str, Any], listed: set[str],
                    source_of: Callable[[str], SourceText | None], classes: Mapping[str, set[str]] = MappingProxyType({}),
                    own: str = "") -> list[dict[str, Any]]:
    """The named definitions in the files around this one, the small ones first."""
    files = definitions.get("files", ())
    found = []
    for number in definitions.get("around", {}).get(path, ()) if names else ():
        if files[number] in listed or (source := source_of(files[number])) is None:
            continue
        text = "\n".join(source.lines)
        found += [(last - first >= _SMALL, {"kind": DEFINITION, "path": source.path, "lines": [first, last],
                                            **({"conditions": [*map(_hide, inside)]}
                                               if (inside := conditions_at(text, first)) else {}),
                                            **_elsewhere(names, source.path, first, last, definitions),
                                            "text": side_context.excerpt(source.lines, first, last, hide=_hide)})
                  for rank, _, (first, last) in _ranked(source, names, set(), classes, {own})
                  if rank != _NAMESAKE]
    return [entry for _, entry in sorted(found, key=lambda item: item[0])]


def _hide(text: str) -> str:
    return redact(text)[0]


def _elsewhere(names: Iterable[str], path: str, first: int, last: int, definitions: Mapping[str, Any]) -> dict[str, Any]:
    """The other places in the reviewed source where a constant that these lines define is defined."""
    found: list[tuple[str, int]] = []
    for name in sorted(names):
        places = [tuple(place) for place in definitions.get("constants", {}).get(name, ())]
        here = [(where, line) for where, line in places if where == path and first <= line <= last]
        found += [place for place in places if here and place not in here]
    return {**({"also_defined_at": [{"path": where, "line": line} for where, line in found[:MAX_PLACES]]} if found else {}),
            **({"further_places": len(found) - MAX_PLACES} if len(found) > MAX_PLACES else {})}


def _named(text: str) -> set[str]:
    """Words that can only be meant as names of code: marked as such, or not spelled like a word."""
    names = {simple_name(quoted or called) for quoted, called in _MARKED.findall(text)}
    names |= {simple_name(name) for name in _QUALIFIED.findall(text) if not name.startswith("std::")}
    return names | {word for word in _IDENTIFIER.findall(text)
                    if "_" in word.strip("_") or any(char.isupper() for char in word[1:]) and not word.isupper()}


def _spans(source: SourceText, names: set[str], asked: set[str]) -> list[tuple[int, int]]:
    """Definitions of the named code in this file, then the functions that call an asked one."""
    return [span for *_, span in _ranked(source, names, asked, {}, set())]


def _ranked(source: SourceText, names: set[str], asked: set[str], classes: Mapping[str, set[str]],
            own: set[str]) -> list[tuple[int, str, tuple[int, int]]]:
    """These definitions and callers, each with how well it fits and the name it is for."""
    text = "\n".join(source.lines)
    if not re.search(rf"(?<!\w)(?:{'|'.join(map(re.escape, sorted(names | asked)))})(?!\w)", text):
        return []
    defined = [item for item in source.subjects if item.kind != "module"]
    found = [(_fit(item.name, classes, own), simple_name(item.name), (item.first, item.last)) for item in defined
             if simple_name(item.name) in names]
    lines = (blank(text) if source.language == C_CPP else text).split("\n")
    if names and source.language == C_CPP:
        inside = [(item.first, item.last) for item in defined if item.kind == "function"]
        found += [(_BY_NAME, "", (first, last)) for first, last in _values(lines, names)
                  if not any(start < first <= end for start, end in inside)]
    if asked:
        call = re.compile(rf"\b(?:{'|'.join(map(re.escape, sorted(asked)))})\s*\(")
        calls = [number for number, line in enumerate(lines, 1) if call.search(line)]
        found += [(_BY_NAME, "", (item.first, item.last)) for item in defined if item.kind == "function"
                  and simple_name(item.name) not in asked
                  and any(item.first < number <= item.last for number in calls)]
    spans: dict[tuple[int, int], tuple[int, str, tuple[int, int]]] = {}
    for entry in found:
        spans.setdefault(entry[2], entry)
    return list(spans.values())


def _values(lines: Sequence[str], names: set[str]) -> list[tuple[int, int]]:
    """Where a C or C++ file defines a constant, the size of an array or another name of a type.

    ``lines`` are without comments, texts and preprocessor lines: a macro needs its other definitions beside it.
    """
    name = rf"(?:{'|'.join(map(re.escape, sorted(names)))})"
    value = re.compile(
        rf"^(?=.*\b(?:const|constexpr|static)\b)[^;(){{}}=]*\b{name}\s*(?:\[[^\]]*\]\s*)*[={{]"
        rf"|^\s*(?!return\b|delete\b|else\b)[A-Za-z_][\w:<>,\s*&]*[\s*&]{name}\s*\[[^\]]+\]\s*(?:\[[^\]]*\]\s*)*[;=,{{]"
        rf"|^\s*{name}\s*=[^=;]*,?\s*$|\benum\b[^;]*[{{,]\s*{name}\b"
        rf"|\busing\s+{name}\s*=|^\s*typedef\b[^;]*\b{name}\s*(?:\[[^\]]*\]\s*)*;")
    named = re.compile(rf"\b{name}\b")
    spans = []
    for number, line in enumerate(lines, 1):
        if not named.search(line):
            continue
        last, most = number, min(len(lines), number + _STATEMENT_LINES - 1)
        if not value.search(line):
            continue
        elif not line.rstrip().endswith(","):
            while last < most and ";" not in lines[last - 1] and "}" not in lines[last - 1]:
                last += 1
        spans.append((number, last))
    return spans
