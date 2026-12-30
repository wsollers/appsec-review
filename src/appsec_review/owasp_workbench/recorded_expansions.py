"""What a compiler front end recorded for single macro uses: the one source that says which definition a line uses.

The records come from outside this job, in a file that the settings name with its hash: one JSON line per asked use, with
an entry for each build. The producer of the file says in ``settled`` whether an entry decides which definition the line
uses, and this module does not judge that again, but for the reasons that it accepts (``ACCEPTED_REASONS``). It checks
that the record was made from the reviewed text and names a definition that the build's own files have at that place. It
also says where the compiler left the line out of a build. Everything else leaves the possible definitions of ``macros``
in place, with the reason.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from appsec_review.storage import canonical_json
from appsec_review.storage.shared import safe_path
from appsec_review.storage.whole_file import read_stream

from . import side_context
from .macros import _LANGUAGE, NO_RECORDS, NOT_GIVEN, MAX_TEXT, Macros, _bare, _cut

SCHEMA, KIND = "appsec-review/macro-expansion/2", "macro_expansion"
MAX_FILE_BYTES = 1 << 29
MAX_USES, MAX_CALLS = 8, 8  # macros used inside one expansion, and functions its code calls
MAX_REASONS, MAX_REASON = 4, 160  # of the producer why an entry is not settled, and the characters of one
# Files that the compiler read there, or one with the definition itself, are not reviewed, and the settings of the run
# explain each of them. The record of the compiler holds without them. Accepted where no other reason is given; a missing
# file without an explanation has another reason.
DEFINITION_LEFT_OUT = "definition_source_not_reviewed"
ACCEPTED_REASONS = frozenset({"included_source_not_reviewed", DEFINITION_LEFT_OUT})
INCLUDED_FILES = "some: source not reviewed"
STATES = frozenset({"expanded", "no_invocation", "not_in_database", "incomplete"})
BY_COMPILER = "built into the compiler"
LEFT_OUT = "this file is in source that was left out of this review; its text is not given"
IGNORES_ITS_ARGUMENTS = "__noop"  # a function built into the compiler that makes no code, whatever it is called with

NO_ROW = "this use was not looked up"
NO_BUILD_ROW = "this use was not looked up in this build"
NOT_THERE = "the record does not have this file"
STALE = "the record was made from another version of this file"
INCOMPLETE = "the record of this file is incomplete"
NO_USE = "no use of the name is recorded here; that says nothing about what the line does"
SEVERAL = "the line is compiled more than once, with different results"
NOT_SETTLED = "the record does not settle this"
OTHER_TEXT = "the recorded definition is not the one in the reviewed files"

side_context.register(KIND, (
    " A `macro_expansion` is what a compiler front end recorded for the `lines` of the asked function, in the `builds` "
    "that each item names. An item of its `definitions` says: this build used this definition here. `uses` are further "
    "macros used inside it, and "
    "`calls` are the functions that the record names for the resulting code (`argument_calls` those written in the "
    "arguments). `included_files` says that the source of some files which the compiler read there was not reviewed: the "
    "definition holds, but nothing is known about the content of those files. "
    "`never_run_calls` stand in parts of it that never run, as in `sizeof` or behind a constant condition: they do nothing, "
    "so never read them as logging. When `calls` is empty and `calls_through_pointer` is not given, the record has no call "
    "by the macro itself. A call is no proof that it is reached or that something is logged: the called function can be "
    "empty or drop the message, and for a name in `calls_virtual` another class's version may run. Judge by its code, and "
    "where that is not shown, say so. Where the recorded calls do not fit the text of the definition, the code is not known. "
    "With `expands_to_no_code` the macro becomes no code there, so in those builds the macro itself writes nothing. "
    "Without either, the resulting code is not known. Only this is established, only for those lines and builds, and "
    "there it takes the place of the possible definitions of a `macro` with the same name. An item with a `limit` was "
    "recorded, but may not hold for every compilation of those lines, so it settles nothing. "
    "`not_established` names lines and builds for which the record settles nothing, and why. It never means that the line "
    "does nothing or logs nothing in that build: there the possible definitions of the `macro` apply, with their rule. A conclusion about the reviewed "
    "program needs every build that is listed. When one is not established, the conclusion must also hold for each of its "
    "possible definitions; otherwise the outcome is `cannot_verify`, and the rationale names that build. A `note`, a cut "
    "text or `further_definitions` stands for a definition that is used but not shown. "
    "Where the `note` says that the file is in source that was left out of this review, name that file and say so in the "
    "rationale. Such an item can show what the asked line calls, logs or leaves undone in that build. It says nothing about "
    "the quality of that source, so it is never by itself a reason for `not_applicable` or `satisfied` in a question about "
    "what that source does. "
    "`not_compiled` names lines that the preprocessor left out of a build, by its recorded result for the condition on line "
    "`directive`: in that build the line is no part of the program and nothing on it runs, so it leaves nothing open "
    "there. This holds only for the builds named. A line that is left out of every listed build is in no reviewed "
    "program: judge the lines that are compiled, and never take a line that is left out as what makes a control hold."))

Key = tuple[str, int, int, str]


class Recorded:
    """The rows of the file, by path, line, column and name of the use."""

    def __init__(self, rows: Mapping[Key, Mapping[str, Mapping[str, Any]]]) -> None:
        self._rows = rows

    def __len__(self) -> int:
        return len(self._rows)

    def of(self, key: Key) -> Mapping[str, Mapping[str, Any]] | None:
        return self._rows.get(key)


def load(root: Path, name: str, sha256: str) -> Recorded | None:
    """The records of the named file, or ``None`` if its hash is not ``sha256``."""
    rows: dict[Key, Mapping[str, Mapping[str, Any]]] = {}

    def add(value: Mapping[str, Any]) -> None:
        key, builds = _row(value)
        if key in rows:
            raise ValueError("the same use twice")
        rows[key] = builds

    return Recorded(rows) if read_records("macro_facts", root, name, sha256, add) else None


def read_records(setting: str, root: Path, name: str, sha256: str, add: Callable[[Any], None]) -> bool:
    """Give each JSON line of the file that ``setting`` names to ``add``; false if its hash is not ``sha256``.

    A file that cannot be read is a mistake in the settings and not a gap, so it raises.
    """
    try:
        with safe_path(root, name).open("rb") as stream:
            data = read_stream(stream, MAX_FILE_BYTES + 1)
    except (OSError, ValueError) as error:
        raise ValueError(f"{setting}: {name} cannot be read ({type(error).__name__})") from error
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"{setting}: {name} is larger than {MAX_FILE_BYTES} bytes")
    if hashlib.sha256(data).hexdigest() != sha256:
        return False
    for number, line in enumerate(data.split(b"\n"), 1):
        if not line.strip():
            continue
        try:
            add(json.loads(line))
        except (ArithmeticError, AttributeError, KeyError, RecursionError, TypeError, ValueError) as error:
            raise ValueError(f"{setting}: line {number} of {name} is no record of this kind "
                             f"({type(error).__name__})") from error
    return True


def _row(value: Mapping[str, Any]) -> tuple[Key, dict[str, Mapping[str, Any]]]:
    if value["schema"] != SCHEMA:
        raise ValueError("schema")
    key = value["path"], value["line"], value["column"], value["macro"]
    if [type(item) for item in key] != [str, int, int, str]:
        raise TypeError("place")
    builds: dict[str, Mapping[str, Any]] = {}
    for entry in value["builds"]:
        if entry["build"] in builds or entry["state"] not in STATES:
            raise ValueError("build")
        if not isinstance(entry["settled"], bool) or not all(isinstance(item, str) for item in _reasons(entry)):
            raise TypeError("settled")
        if entry["settled"] and (entry["state"] != "expanded" or _reasons(entry)):
            raise ValueError("settled")
        for expansion in entry["expansions"]:
            if not all(isinstance(item["macro"], str) for item in expansion["nested"]):
                raise TypeError("nested")
            for definition in (expansion["definition"], *(item["definition"] for item in expansion["nested"])):
                if definition["origin"] == "file" and [type(definition[key]) for key in ("path", "line")] != [str, int]:
                    raise TypeError("definition")
                if definition["origin"] in {"file", "command_line"} and not (
                        isinstance(definition["head"], str) and isinstance(definition["body"], str)):
                    raise TypeError("definition")
        if (left_out := entry.get("not_compiled")) is not None and (
                type(left_out["directive"]) is not int or entry["state"] != "no_invocation"):
            raise ValueError("not_compiled")
        if entry["state"] == "expanded" and not entry["expansions"]:
            raise ValueError("expansions")
        builds[entry["build"]] = entry
    return key, builds


def _reasons(entry: Mapping[str, Any]) -> list[Any]:
    """Why the producer calls an entry not settled."""
    given = entry.get("not_settled_because") or []
    return given if isinstance(given, list) else [given]


def _settles(entry: Mapping[str, Any]) -> bool:
    reasons = entry.get("not_settled_because")
    if entry["settled"] or entry["state"] != "expanded" or not isinstance(reasons, list) or not reasons:
        return entry["settled"]
    # Without the text of a definition in left-out source nothing says what it is.
    return ACCEPTED_REASONS.issuperset(reasons) and not (DEFINITION_LEFT_OUT in reasons and any(
        definition.get("body") is None for expansion in entry["expansions"]
        for definition in (expansion["definition"], *(item["definition"] for item in expansion["nested"]))))


def _left_out_by(entry: Mapping[str, Any], sha256: str | None) -> int | None:
    """The line of the condition that leaves the use out of a build, if the record has one for the reviewed text."""
    if sha256 is None or entry.get("source_sha256") != sha256 or not isinstance(entry.get("units"), Mapping):
        return None
    return (entry.get("not_compiled") or {}).get("directive")


def _open(entry: Mapping[str, Any], sha256: str | None) -> str | None:
    """Why the entry of a build shows no definition, if it does not."""
    if entry["state"] == "not_in_database":
        return NOT_THERE
    if sha256 is None or entry.get("source_sha256") != sha256:
        return STALE
    if entry["state"] == "no_invocation":
        return NO_USE
    if entry["state"] == "incomplete":
        return INCOMPLETE
    first, *others = entry["expansions"]
    if any((other["definition"], other["nested"]) != (first["definition"], first["nested"]) for other in others):
        return SEVERAL
    return None


class Expansions:
    """The established definitions of the macros on the lines of a function, checked against the reviewed files."""

    def __init__(self, recorded: Recorded, macros: Macros, hide: Callable[[str], str]) -> None:
        self._recorded, self._macros, self._hide = recorded, macros, hide
        self._uses: dict[tuple[Key, str], str | None] = {}
        self._accepted: set[tuple[Key, str]] = set()
        self._not_compiled: set[tuple[Key, str]] = set()

    def of(self, record: Mapping[str, Any], text: str) -> dict[str, tuple[dict[str, Any], bool]]:
        """Per macro on the lines its entry, and whether every line is settled in every build that reads the file.

        ``text`` is the excerpt of the record without comments and texts. A macro without a recorded definition has no
        entry, unless a build leaves the line out.
        """
        locator = record["reference"]["locator"]
        path, first = locator["path"], locator["lines"][0]
        uses: dict[str, list[tuple[int, int]]] = {}
        for number, line in enumerate(text.split("\n"), first):
            for match in re.finditer(r"[A-Za-z_]\w*", line):
                uses.setdefault(match[0], []).append((number, match.start() + 1))
        readers = self._macros.builds(path)
        found = {}
        for name in self._macros.known(path, uses) if readers else ():
            entry = self._entry(path, name, uses[name], readers, locator.get("file_sha256"))
            if entry["definitions"] or "not_compiled" in entry:
                found[name] = entry, not entry.get("not_established")
        return found

    def _entry(self, path: str, name: str, uses: list[tuple[int, int]], readers: list[str],
               sha256: str | None) -> dict[str, Any]:
        lines: dict[bytes, dict[str, list[int]]] = {}  # of each result per build
        results: dict[bytes, tuple[str, dict[str, Any]]] = {}
        for line, column in uses:
            key = path, line, column, name
            row = self._recorded.of(key)
            others = [label for label, entry in (row or {}).items()
                      if label not in readers and entry["state"] != "not_in_database"]
            for label in (*readers, *others):
                entry = None if row is None else row.get(label)
                directive = None if entry is None else _left_out_by(entry, sha256)
                reason = NO_ROW if row is None else NO_BUILD_ROW if entry is None else _open(entry, sha256)
                item = self._item(label, name, entry) if reason is None and entry is not None else None
                if entry is not None and reason in {NO_USE, INCOMPLETE} and (why := self._why(entry)):
                    reason = f"{reason} ({why})"
                if directive is not None:
                    reason = None
                elif item is None:
                    reason = reason or OTHER_TEXT
                else:
                    reason = item.get("limit")
                self._uses[key, label] = reason
                if directive is not None:
                    self._not_compiled.add((key, label))
                elif reason is None and entry is not None and not entry["settled"]:
                    self._accepted.add((key, label))
                for kind, shown in (("definitions", item), ("not_established", {"reason": reason} if reason else None),
                                    ("not_compiled", None if directive is None else {"directive": directive})):
                    if shown is None:
                        continue
                    same = canonical_json(shown)
                    results[same] = kind, shown
                    where = lines.setdefault(same, {}).setdefault(label, [])
                    if line not in where:
                        where.append(line)
        found: dict[str, list[dict[str, Any]]] = {"definitions": [], "not_compiled": [], "not_established": []}
        for same, (kind, shown) in results.items():
            together: dict[tuple[int, ...], list[str]] = {}
            for label, where in lines[same].items():
                together.setdefault(tuple(where), []).append(label)
            found[kind].extend(
                {"builds": labels, "lines": list(where), **shown} for where, labels in together.items())
        if missing := self._macros.unrecorded:
            found["not_established"].append({"reason": NO_RECORDS.format(missing)})
        return {"kind": KIND, "name": name,
                **{kind: items for kind, items in found.items() if items or kind == "definitions"}}

    def _item(self, label: str, name: str, entry: Mapping[str, Any]) -> dict[str, Any] | None:
        first, *others = entry["expansions"]
        left_out = DEFINITION_LEFT_OUT in _reasons(entry)
        definition = self._definition(label, name, first["definition"], left_out)
        if definition is None:
            return None
        nested = {canonical_json([item["macro"], item["definition"]]): item for item in first["nested"]
                  if item["macro"] not in _LANGUAGE}
        uses = []
        for item in nested.values():
            inner = self._definition(label, item["macro"], item["definition"], left_out)
            if inner is None:
                return None
            uses.append({"name": item["macro"], **inner})
        generated = first.get("generated")
        limit = None if _settles(entry) else f"{NOT_SETTLED}: {self._why(entry) or 'no reason given'}"
        known = isinstance(generated, Mapping) and not limit and all(
            other.get("generated") == generated for other in others)
        return {**definition, **({"uses": uses[:MAX_USES]} if uses else {}),
                **({"further_uses": len(uses) - MAX_USES} if len(uses) > MAX_USES else {}),
                **(_code(generated, first, self._macros) if known else {}), **({"limit": limit} if limit else {}),
                **({"included_files": INCLUDED_FILES} if not limit and not entry["settled"] else {})}

    def _why(self, entry: Mapping[str, Any]) -> str:
        reasons = [reason for reason in _reasons(entry) if reason != entry["state"]]  # which the text beside it says
        return "; ".join(_cut(self._hide(" ".join(reason.replace("_", " ").split())), MAX_REASON)
                         for reason in reasons[:MAX_REASONS])

    def _definition(self, label: str, name: str, definition: Mapping[str, Any],
                    left_out: bool) -> dict[str, Any] | None:
        """The definition as it is sent, or ``None`` if the build's files do not have it at that place."""
        origin = definition["origin"]
        if origin not in {"file", "command_line"}:
            return {"note": BY_COMPILER if origin == "compiler" else NOT_GIVEN["outside"]}
        path, line = (definition["path"], definition["line"]) if origin == "file" else (None, 0)
        found = self._macros.holds(label, name, path, line, f"{definition['head']} {definition['body']}")
        if found is None:
            return None
        where, text = found
        note = NOT_GIVEN["arguments"] if path is None else LEFT_OUT if left_out else NOT_GIVEN["file"]
        return {"path": where, **({"line": line} if line else {}),
                **({"note": note} if text is None else {"definition": _cut(self._hide(f"#define {text}"), MAX_TEXT)})}

    def summary(self) -> list[str]:
        """Per build how many of the asked uses are settled, and how many are not for which reason."""
        counts: dict[str, Counter[str | None]] = {}
        for (_, label), reason in self._uses.items():
            counts.setdefault(label, Counter())[reason] += 1
        accepted = Counter(label for _, label in self._accepted)
        left_out = Counter(label for _, label in self._not_compiled)
        return [f"recorded macro expansions, build {label}: {found[None]} of {found.total()} asked uses are settled" + (
            f" ({accepted[label]} with files whose source was not reviewed)" if accepted[label] else "") + (
            f" ({left_out[label]} on lines that the build leaves out)" if left_out[label] else "") + "".join(
            f"; {count}: {reason}" for reason, count in sorted(found.items(), key=str) if reason)
            for label, found in sorted(counts.items())]


def _is_empty(expansion: Mapping[str, Any], macros: Macros) -> bool:
    """If the macro is replaced by nothing, by itself or through one other macro after the other."""
    inner = {item["macro"]: item["definition"] for item in expansion["nested"]}
    definition, seen = expansion["definition"], set()
    while body := _bare(definition.get("body") or ""):
        match = re.fullmatch(r"(\w+)(?:\([^()]*\))?", body)
        if body == IGNORES_ITS_ARGUMENTS and body not in inner and not macros.defined(body):
            break
        if match is None or match[1] in seen or match[1] not in inner:
            return False
        seen.add(match[1])
        definition = inner[match[1]]
    return definition["origin"] in {"file", "command_line"}


def _code(generated: Mapping[str, Any], expansion: Mapping[str, Any], macros: Macros) -> dict[str, Any]:
    """The functions that the code of an expansion calls, where the record names them."""
    kinds = ("calls", "argument_calls", "never_run_calls", "calls_virtual")
    named = {kind: generated.get(kind, []) for kind in kinds}
    if "calls" not in generated or not all(
            isinstance(names, list) and all(isinstance(name, str) for name in names) for names in named.values()):
        return {}
    own, arguments, never_run, virtual = (sorted({*names}) for names in named.values())
    if {*virtual} - {"", *own, *arguments, *never_run}:  # A call without its part of the record; "" is one of a pointer.
        return {}
    pointer = generated.get("calls_through_pointer") or "" in virtual
    if (generated.get("statements"), generated.get("expressions")) == (0, 0) and not (
            own or pointer or virtual or never_run or arguments):
        return {"expands_to_no_code": True} if _is_empty(expansion, macros) else {}
    shown = {"calls": own[:MAX_CALLS], "argument_calls": arguments[:MAX_CALLS], "never_run_calls": never_run[:MAX_CALLS]}
    # The record marks virtual functions in every part; one that never runs needs no warning.
    virtual = [name for name in virtual if name in {*shown["calls"], *shown["argument_calls"]}]
    return {**{kind: names for kind, names in shown.items() if names or kind == "calls" and not pointer},
            **({"further_calls": len(own) - MAX_CALLS} if len(own) > MAX_CALLS else {}),
            **({"calls_through_pointer": True} if pointer else {}), **({"calls_virtual": virtual} if virtual else {})}
