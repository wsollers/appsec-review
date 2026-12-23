"""Which source lines to show with a question.

The choice depends only on the question and the snapshot, so the job and the command show the same
lines, and findings that share an assumption get the same request about it. Everything is measured
against one size limit. Whatever does not fit is named, because an answer of yes must not rest on
source the checker never saw.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
import os
from pathlib import Path
import posixpath
import re

from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption, split_name
from appsec_review.lean.determination.identity import SourceLocation, lines_sha256
from appsec_review.lean.determination.intake import SourceTree
from appsec_review.lean.determination.inventory import CODE_DEPENDENCIES, CallGraph, FunctionFingerprint
from appsec_review.lean.determination.model import ModelManifest, check_manifest
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.render import version_of
from appsec_review.lean.determination.statement_check import Excerpt, HarnessReading
from appsec_review.lean.determination.tracing import functions_at
from appsec_review.lean.determination.vocabulary import AssumptionKind, DependencyKind

Selection = tuple[tuple[Excerpt, ...], tuple[str, ...]]

_AROUND = 5
_NAMED = 100
_STARTS_NAMED = 20
_CALLERS_NAMED = 10
_INCLUDE = re.compile(r'\s*#\s*(?:include|import)\s*(?:"([^"]+)"|<([^>]*/[^>]+)>)')
_REFERENCE = re.compile(r"(.+?):([1-9]\d{0,8})(?:-([1-9]\d{0,8}))?")
_STARTS_THREAD = re.compile(r"thread_?(?:create|new|start|spawn)|create_?thread|thrd_create|_M_start_thread|_beginthread"
                            r"|GOMP_parallel|__kmpc_fork_call", re.IGNORECASE)
_HANDLES_SIGNALS = re.compile(r"(?:bsd_|__sysv_)?signal|sigaction|sigset|timer_create|SetConsoleCtrlHandler")


def _readable(line: str) -> str:
    return "".join(ch if ch.isprintable() or ch == "\t" else f"<U+{ord(ch):04X}>" for ch in line)


class SourceFiles:
    """The target's files, as lines that can be put in a request."""

    def __init__(self, root: Path) -> None:
        self.tree = SourceTree(root)
        self._root = Path(root).resolve(strict=True)
        self._lines: dict[str, tuple[str, ...] | None] = {}
        self._by_name: dict[str, list[str]] | None = None

    def lines(self, path: str) -> tuple[str, ...] | None:
        if path not in self._lines:
            content = self.tree.content(path)
            self._lines[path] = None if content is None else tuple(
                _readable(line.removesuffix(b"\r").decode("utf-8", "replace"))
                for line in content.removesuffix(b"\n").split(b"\n"))
        return self._lines[path]

    def included(self, path: str) -> Iterator[str]:
        """The target's own headers that a file names, when the name fits exactly one file."""
        for line in self.lines(path) or ():
            found = _INCLUDE.match(line)
            if found is None:
                continue
            name = posixpath.normpath(found[1] or found[2])
            beside = posixpath.normpath(posixpath.join(posixpath.dirname(path), name))
            if found[1] and self.tree.content(beside) is not None:
                yield beside
                continue
            matches = [row for row in self._named(posixpath.basename(name)) if f"/{row}".endswith(f"/{name}")]
            if len(matches) == 1:
                yield matches[0]

    def _named(self, name: str) -> list[str]:
        if self._by_name is None:
            self._by_name = {}
            for folder, inner, files in os.walk(self._root):
                inner[:] = sorted(row for row in inner if row != ".git")
                place = Path(folder).relative_to(self._root)
                for file in files:
                    self._by_name.setdefault(file, []).append((place / file).as_posix())
        return self._by_name.get(name, [])


@dataclass(slots=True)
class Code:
    """One model's contract and manifest, with the functions and files of the same snapshot.

    ``limit`` is the number of source characters one request may show.
    """

    contract: ComponentContract
    manifest: ModelManifest
    graph: CallGraph
    files: SourceFiles
    limit: int
    _callees: dict[str, tuple[str, ...]] = field(init=False)
    _written: dict[str, set[int]] = field(init=False)

    def __post_init__(self) -> None:
        problems = check_manifest(self.manifest, self.contract)
        if problems:
            raise ValueError(problems[0])
        inventory = self.graph.inventory
        if inventory.ref != self.manifest.inventory:
            raise ValueError("the model was made from a different inventory")
        keys = {row.function_id: row.key for row in self.manifest.functions}
        self._callees = {row.key: tuple(keys[name] for name in row.callees if name in keys)
                         for row in self.manifest.functions}
        self._written = {}
        for row in inventory.functions:
            if row.in_target and row.source_path is not None and row.start_line is not None:
                self._written.setdefault(row.source_path, set()).update(
                    range(row.start_line, (row.end_line or row.start_line) + 1))

    def key(self, function_id: str) -> str | None:
        row = self.manifest.function(function_id)
        return None if row is None else row.key

    def called_in_model(self, key: str) -> tuple[str, ...]:
        """The functions the model says one function calls."""
        return self._callees.get(key, ())

    def outside_functions(self, path: str) -> list[int]:
        """The lines of a file that belong to no function: includes, constants, types and globals."""
        written = self._written.get(path, set())
        return [number for number in range(1, len(self.files.lines(path) or ()) + 1) if number not in written]


def _name(row: FunctionFingerprint) -> str:
    """The unit tells the compiled versions of one function apart."""
    return row.qualified_name if row.unit is None else f"{row.qualified_name} (compiled in {row.unit})"


def _nearest_first(start: Iterable[str], step: Callable[[str], Iterable[str]]) -> Iterator[str]:
    level = list(dict.fromkeys(start))
    seen = set(level)
    while level:
        level = sorted({item for key in level for item in step(key)} - seen)
        seen.update(level)
        yield from level


class _Shown:
    """Lines collected for one request. What is added first is the last to be left out."""

    def __init__(self, code: Code) -> None:
        self._code = code
        self._lines: dict[str, set[int]] = {}
        self._size = 0
        self._notes: dict[str, None] = {}
        self._left: dict[tuple[str, int, int], str] = {}
        self._tried: set[str] = set()
        self._deeper: set[str] = set()

    def note(self, text: str) -> None:
        self._notes.setdefault(text[:2000])

    def _add(self, path: str, numbers: Iterable[int], limit: int) -> bool:
        text, known = self._code.files.lines(path) or (), self._lines.get(path, set())
        new = set(numbers) - known
        size = sum(len(text[number - 1]) + 1 for number in new)
        if self._size + size > limit:
            return False
        self._size += size
        self._lines[path] = known | new
        return True

    def lines(self, path: str, first: int, last: int, what: str) -> None:
        text = self._code.files.lines(path)
        if text is None or last > len(text):
            self.note(f"{what} ({path}:{first}-{last}) is not in the source, for example because the build makes it.")
        elif not self._add(path, range(first, last + 1), self._code.limit):
            self._left.setdefault((path, first, last), f"{what} ({path}:{first}-{last}) did not fit."[:2000])

    def function(self, key: str, why: str) -> None:
        row = self._code.graph.rows.get(key)
        self._tried.add(key)
        if row is None:
            self.note(f"{key}, {why}, is not among the compiled functions.")
        elif not row.in_target:
            self.note("Functions from outside the target, such as library code, are not shown.")
        elif row.source_path is None or row.start_line is None:
            if not row.compiler_generated:
                self.note(f"{row.qualified_name}, {why}, has no known source lines.")
        else:
            first, last = row.start_line, row.end_line or row.start_line
            content = self._code.files.tree.content(row.source_path)
            if content is not None and row.source_text_sha256 not in (None, lines_sha256(content, first, last)):
                raise ValueError(f"{row.source_path} is not the file the functions were read from")
            self.lines(row.source_path, first, last, f"{row.qualified_name}, {why},")

    def functions(self, keys: Iterable[str], why: str) -> None:
        for key in keys:
            self.function(key, why)

    def below(self, start: Iterable[str], why: str) -> None:
        """What these functions call, and what those call, as far as it fits.

        Few steps down, a large program reaches nearly all of its code. After the first step, a step is
        therefore shown whole or not at all, and one sentence says how many functions are missing.
        """
        graph = self._code.graph
        seen = {key for key in start if key in graph.rows}
        level, first = sorted({item for key in seen for item in graph.callees(key)} - seen), True
        while level:
            if not first and not self._fit(level):
                rest = (*level, *_nearest_first(level, graph.callees))
                self._deeper.update(key for key in rest if graph.rows[key].in_target)
                return
            self.functions(level, why)
            seen.update(level)
            level, first = sorted({item for key in level for item in graph.callees(key)} - seen), False

    def _fit(self, keys: Iterable[str]) -> bool:
        wanted: dict[str, set[int]] = {}
        for row in map(self._code.graph.rows.__getitem__, keys):
            if row.in_target and row.source_path is not None and row.start_line is not None:
                wanted.setdefault(row.source_path, set()).update(range(row.start_line, (row.end_line or row.start_line) + 1))
        size = self._size
        for path, numbers in wanted.items():
            text = self._code.files.lines(path) or ()
            size += sum(len(text[number - 1]) + 1 for number in numbers - self._lines.get(path, set())
                        if number <= len(text))
        return size <= self._code.limit

    def place(self, place: SourceLocation, what: str) -> None:
        """The functions at a place or, when it is in none, the lines around it."""
        files, first = self._code.files, place.start_line
        at = f"{place.path}:{first}" if first else place.path
        if not files.tree.locate(place)[1]:
            self.note(f"{what} names {at}, and the source does not have that text there.")
            return
        found = sorted(functions_at(place, self._code.graph))
        self.functions(found, f"at {at}")
        if first is None:
            if not found:
                self.note(f"{what} names {at} without saying where in the file.")
        elif not any(self._holds(key, place) for key in found):
            last = min((place.end_line or first) + _AROUND, len(files.lines(place.path) or ()))
            self.lines(place.path, max(1, first - _AROUND), last, what)

    def _holds(self, key: str, place: SourceLocation) -> bool:
        row, first, last = self._code.graph.rows[key], place.start_line, place.end_line or place.start_line
        if first is None or last is None or row.start_line is None or row.end_line is None:
            return False
        return row.source_path == place.path and row.start_line <= first and last <= row.end_line

    def reference(self, text: str) -> None:
        """A place written as ``path:line`` or ``path:first-last``. Any other reference is only text."""
        found = _REFERENCE.fullmatch(text)
        if found and self._code.files.lines(found[1]) is not None:
            first, last = int(found[2]), int(found[3] or found[2])
            if first <= last:
                self.place(SourceLocation(found[1], first, last), "The assumption")

    def declarations(self) -> None:
        """What the files shown so far, and the headers they name, declare outside functions.

        A function alone does not show how large a member or a constant is. This may use a quarter
        of the limit, so that large headers never push out functions.
        """
        shown = tuple(self._lines)
        limit = min(self._size + self._code.limit // 4, self._code.limit)
        for path in dict.fromkeys((*shown, *(row for known in shown for row in self._code.files.included(known)))):
            if not self._add(path, self._code.outside_functions(path), limit):
                self._left.setdefault((path, 0, 0), f"What {path} declares outside functions did not fit.")

    def callers(self, keys: Iterable[str], *, all_of_them: bool) -> None:
        graph = self._code.graph
        called = tuple(dict.fromkeys(key for key in keys if key in graph.rows))
        if not called:
            return
        for unit in graph.inventory.incomplete_units:
            self.note(f"{unit.path} could not be compiled, so callers in it are not known.")
        for key in called:
            row = graph.rows[key]
            if not graph.callers(key):
                self.note(f"Nothing in the source calls {_name(row)}.")
            if row.address_taken:
                self.note(f"{_name(row)} may also be called through a pointer. Every function that makes "
                          "such calls counts as a caller here.")
        if all_of_them:
            self.functions(_nearest_first(called, graph.callers), "which can reach the function in question")
        else:
            self.functions(sorted({row for key in called for row in graph.callers(key)} - set(called)),
                           "which calls the function in question")

    def result(self) -> Selection:
        excerpts = []
        for path, numbers in sorted(self._lines.items()):
            text = self._code.files.lines(path) or ()
            runs: list[list[int]] = []
            for number in sorted(numbers):
                if runs and runs[-1][-1] == number - 1:
                    runs[-1].append(number)
                else:
                    runs.append([number])
            for run in runs:
                said = [number for number in run if text[number - 1].strip()]
                if said:
                    excerpts.append(Excerpt(path, said[0], said[-1], "\n".join(text[said[0] - 1:said[-1]])))
        left = list(self._left.values())
        if len(left) > _NAMED:
            left = [*left[:_NAMED], f"{len(left) - _NAMED} more parts of the source did not fit."]
        if deeper := len(self._deeper - self._tried):
            left.insert(0, f"{deeper} of the functions that are called only further down did not fit.")
        return tuple(excerpts), (*self._notes, *left)


def for_statement(code: Code, claim: Claim, proposition: FrozenProposition) -> Selection:
    """The claimed lines, the checked function and the target functions it calls.

    When the build has several compiled versions of the function, every one of them is shown with its
    callers, whether the statement covers it or not.
    """
    shown, stated = _Shown(code), []
    for item in proposition.stated_functions:
        key = code.key(item)
        if key is None:
            raise ValueError(f"{item} is not in the manifest")
        stated.append(key)
    for place in claim.locations:
        shown.place(place, "The finding")
    shown.functions(stated, "the checked function")
    shown.declarations()
    shown.functions(_nearest_first(stated, code.called_in_model), "which the checked function calls")
    _versions(code, shown, stated)
    for flow in claim.alert.data_flows if claim.alert else ():
        for step in flow:
            if step.location is not None:
                shown.place(step.location, "The finding")
    return shown.result()


def _versions(code: Code, shown: _Shown, stated: list[str]) -> None:
    """The other compiled versions of the checked function, and what calls each of them.

    Which version runs depends on the file that uses the function, so the callers are what tells a
    reader which one a finding can be about.
    """
    rows = code.graph.rows
    if stated[0] not in rows:
        return
    version = version_of(rows[stated[0]])
    found = [*stated, *sorted(key for key, row in rows.items() if key not in stated and version_of(row) == version)]
    if len(found) == 1:
        return
    shown.functions(found[len(stated):], "a compiled version that the statement does not cover")
    shown.functions(_nearest_first(found[len(stated):], code.graph.callees),
                    "which a compiled version that the statement does not cover calls")
    shown.callers(found, all_of_them=False)
    for key in found:
        callers = [f"{_name(row)} at {row.source_path}:{row.start_line}"
                   for row in map(rows.__getitem__, code.graph.callers(key))]
        more = f"; and {len(callers) - _CALLERS_NAMED} more" if len(callers) > _CALLERS_NAMED else ""
        shown.note(f"{_name(rows[key])} is {'' if key in stated else 'NOT '}covered by the statement."
                   + (f" It is called by: {'; '.join(callers[:_CALLERS_NAMED])}{more}." if callers else ""))


def _relying(code: Code, assumption_id: str) -> tuple[str, ...]:
    stated = {row.function_id for row in code.contract.functions
              for condition in row.preconditions if assumption_id in condition.assumption_ids}
    return tuple(row.key for row in code.manifest.functions
                 if row.function_id in stated or assumption_id in row.assumption_ids)


def for_assumption(code: Code, assumption: ExternalAssumption, others: Mapping[str, Code] = {}) -> Selection:
    """The functions an assumption is about, their callers when it is about those, and who relies on it.

    Nothing here depends on a finding. For a fact that several contracts state, ``others`` has the other
    contracts by ID, and the functions they list for it are shown as well.
    """
    shown, kind = _Shown(code), DependencyKind
    about = [row for row in assumption.describes if row.kind in CODE_DEPENDENCIES]
    compiled = tuple(row.subject for row in assumption.describes
                     if row.kind is kind.LIBRARY and row.subject in code.graph.rows)
    named = tuple(dict.fromkeys((*(row.subject for row in about if row.kind is not kind.PROGRAM), *compiled)))
    relying = _relying(code, assumption.assumption_id)

    def subjects(how: DependencyKind) -> tuple[str, ...]:
        return tuple(row.subject for row in about if row.kind is how)

    shown.functions(named, "which the assumption is about")
    for text in assumption.source_refs:
        shown.reference(text)
    keepers = assumption.keepers
    listed = _listed(code, assumption, others)
    shown.functions(listed, "which the contract lists for this")
    if not named:
        shown.functions(relying, "which relies on this")
    shown.declarations()
    if keepers is not None:
        shown.functions(_members(code, keepers.classes), "a member of the class in question")
        shown.callers(listed, all_of_them=False)
        shown.below((row for key in listed if key in code.graph.rows for row in code.graph.callers(key)),
                    "which code that has the object calls, and may hand it to")
    shown.callers(subjects(kind.DIRECT_CALLERS), all_of_them=False)
    shown.callers(subjects(kind.TRANSITIVE_CALLERS), all_of_them=True)
    known = [key for key in (*subjects(kind.FUNCTION_CLOSURE), *compiled) if key in code.graph.rows]
    shown.below(known, "which the function in question calls")
    threads = assumption.kind is AssumptionKind.CONCURRENCY
    if subjects(kind.PROGRAM):
        starts = _starts(code) if threads else ()
        shown.functions(starts, _STARTS)
        shown.callers(relying, all_of_them=True)
        if threads:
            _threads(code, shown, starts)
        else:
            shown.note("This is about the whole program. Only the functions it lists, those that rely on it, and "
                       "what can reach them were chosen to be shown.")
    shown.functions(relying, "which relies on this")
    shown.declarations()
    return shown.result()


def _members(code: Code, classes: Iterable[str]) -> list[str]:
    named = frozenset(classes)
    return [row.key for row in code.graph.inventory.functions if split_name(row.qualified_name)[0] in named]


def _listed(code: Code, fact: ExternalAssumption, others: Mapping[str, Code]) -> list[str]:
    """The functions that make a fact true, keep it or end it, in every contract that states it."""
    found: dict[str, None] = {}
    for where in (code, *(others[name] for name in (fact.keepers.contracts if fact.keepers else ()) if name in others)):
        said = fact if where is code else where.contract.assumption(fact.assumption_id)
        if said is not None and said.keepers is not None:
            found.update(dict.fromkeys(key for item in said.keepers.listed if (key := where.key(item)) is not None))
    return list(found)


def for_entry(code: Code, function_id: str) -> Selection:
    """An entry function, everything that can reach it, and what those run before they call it."""
    shown, entry, graph = _Shown(code), code.key(function_id), code.graph
    if entry is None:
        raise ValueError(f"{function_id} is not in the manifest")
    shown.function(entry, "the entry function")
    shown.declarations()
    shown.callers((entry,), all_of_them=True)
    callers = tuple(_nearest_first((entry,), graph.callers))
    shown.below((*callers, entry), "which the functions that can reach it call")
    return shown.result()


_STARTS = "which starts a thread or installs a signal handler"


def _starts(code: Code) -> tuple[str, ...]:
    """The target's functions that start a thread or install a signal handler.

    The call itself is often in a library template, such as the constructor of ``std::thread``. Its
    callers are followed until they are the target's own.
    """
    graph = code.graph
    calling = [row.key for row in graph.inventory.functions
               if any(_STARTS_THREAD.search(name) or _HANDLES_SIGNALS.fullmatch(name)
                      for name in (*row.callees, *row.external_callees))]
    through = _nearest_first(calling, lambda key: () if graph.rows[key].in_target else graph.callers(key))
    return tuple(sorted(key for key in (*calling, *through) if graph.rows[key].in_target))


def _threads(code: Code, shown: _Shown, starts: tuple[str, ...]) -> None:
    """What the threads and handlers run, and a note on how they were searched for."""
    graph, rows = code.graph, code.graph.rows
    using = sorted({key for start in starts for key in graph.callers(start) if rows[key].in_target} - set(starts))
    shown.functions(using, "which calls one that starts a thread or installs a signal handler")
    runs = _handed_over(code, (*starts, *using))
    shown.functions(runs, "which may run in another thread or a signal handler")
    shown.functions(_nearest_first(runs, graph.callees), "which another thread or a signal handler may call")
    named = [f"{rows[key].qualified_name} ({rows[key].source_path}:{rows[key].start_line})" for key in starts]
    more = f" and {len(named) - _STARTS_NAMED} more" if len(named) > _STARTS_NAMED else ""
    shown.note("Every compiled function of this code was searched for calls that start a thread or install a signal "
               "handler. Calls into other libraries were judged by their names only. Found: "
               + (", ".join(named[:_STARTS_NAMED]) + more if named else "none") + ".")


def _handed_over(code: Code, keys: Iterable[str]) -> tuple[str, ...]:
    """The functions that these name without calling them, and the ones written inside these."""
    inside: dict[str, None] = {}
    rows = [row for row in code.graph.inventory.functions
            if row.in_target and row.source_path is not None and row.start_line is not None]
    for key in keys:
        start = code.graph.rows[key]
        if start.source_path is None or start.start_line is None:
            continue
        first, last = start.start_line, start.end_line or start.start_line
        words = set(re.findall(r"\w+", "\n".join((code.files.lines(start.source_path) or ())[first - 1:last])))
        for row in rows:
            within = row.source_path == start.source_path and first <= row.start_line <= (row.end_line or 0) <= last
            if row.key != key and (within or row.address_taken and row.qualified_name.rsplit("::", 1)[-1] in words):
                inside[row.key] = None
    return tuple(sorted(inside))


def for_harness(code: Code, claim: Claim, reading: HarnessReading) -> Selection:
    """As for a statement, and the callers too, because a harness limits what they may pass."""
    shown, rows = _Shown(code), code.graph.rows
    for place in claim.locations:
        shown.place(place, "The finding")
    scoped = {code.key(row.function_id) for row in code.contract.functions
              if reading.function in (row.function_id, row.qualified_name, row.linkage_name)}
    keys = sorted(filter(None, scoped)) or sorted(
        key for key, row in rows.items()
        if row.in_target and reading.function in (key, row.linkage_name, row.qualified_name))
    if not keys:
        shown.note(f"No function named {reading.function} was found in the source.")
    shown.functions(keys, "which the harness runs")
    shown.declarations()
    shown.functions(_nearest_first((key for key in keys if key in rows), lambda key: rows[key].callees),
                    "which the tested function calls")
    shown.callers(keys, all_of_them=True)
    return shown.result()
