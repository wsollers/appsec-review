"""Which source lines to show with a question.

The choice depends only on the question and the snapshot, so the job and the command show the same
lines, and findings that share an assumption get the same request about it. Everything is measured
against one size limit. Whatever does not fit is named, because an answer of yes must not rest on
source the checker never saw.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
import os
from pathlib import Path
import posixpath
import re
from types import MappingProxyType

from appsec_review.jobs.job_lean_statement_check.function_lines import function_lines, places_of
from appsec_review.jobs.job_lean_statement_check.included_text import Around, text_includes
from appsec_review.jobs.job_lean_statement_check.signatures import Signatures
from appsec_review.jobs.job_lean_statement_check.thread_notes import RUNS_FIRST, STARTS, thread_notes
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption, split_name
from appsec_review.lean.determination.expressions import function_names
from appsec_review.lean.determination.identity import SourceLocation, lines_sha256
from appsec_review.lean.determination.intake import SourceTree
from appsec_review.lean.determination.inventory import CODE_DEPENDENCIES, CallGraph, FunctionFingerprint
from appsec_review.lean.determination.model import ModelManifest, check_manifest
from appsec_review.lean.determination.object_access import AccessWay, FactAccess, FunctionAccess, ObjectAccess
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.render import version_of
from appsec_review.lean.determination.source_lists import SourceList
from appsec_review.lean.determination.statement_check import Excerpt, HarnessReading
from appsec_review.lean.determination.thread_access import ThreadAccess
from appsec_review.lean.determination.tracing import functions_at
from appsec_review.lean.determination.vocabulary import AssumptionKind, DependencyKind, SourceListKind

#: The lines to show, what the agent is told about the rest, and for the record what each list lacks.
Selection = tuple[tuple[Excerpt, ...], tuple[str, ...], tuple[SourceList, ...]]

_AROUND = 5
_NAMED = 100
_STARTS_NAMED = 20
_CALLERS_NAMED = 10
_LONGEST_LIST = 1900
_LISTS_IN_FULL = 10
_ONE_THREAD = "model:one-thread:"
_CAN_CHANGE = "NOT SHOWN, BUT THEY MAY CHANGE IT"
_ALL_THAT_CHANGE = "THE ONLY FUNCTIONS THAT CAN CHANGE IT"
_WAYS = {AccessWay.CREATE: "makes", AccessWay.WRITE: "changes", AccessWay.RELEASE: "frees"}
_CAN_CALL = "NOT SHOWN, BUT THEY CAN CALL THE FUNCTION"
_ALL_AROUND = "THE ONLY FUNCTIONS IN WHICH THE ORDER MATTERS"
_IS_CALLED = "NOT SHOWN, BUT SHOWN CODE CALLS THEM"
_CALLS_CALLER = "NOT SHOWN, BUT THEY CALL ONE OF THE CALLERS"
_PART_OF_CALLERS = "READ EACH OF THESE AS PART OF EVERY FUNCTION THAT CALLS IT"
_NO_SOURCE = "NO SOURCE HERE, BUT THEY CALL THE FUNCTION DIRECTLY"
_NO_SOURCE_ABOVE = "NO SOURCE HERE, BUT THEY CAN REACH THE FUNCTION THROUGH ONE OF ITS CALLERS"
_INCLUDE = re.compile(r'\s*#\s*(?:include|import)\s*(?:"([^"]+)"|<([^>]*/[^>]+)>)')
_ANY_INCLUDE = re.compile(r'\s*#\s*(?:include|import|include_next)\s*("[^"]+"|<[^>]+>)')
_INCLUDED_FILE = re.compile(r'"([^"]+)"|<([^>]+)>')
_NOT_FOLLOWED = "SHOWN FILES INCLUDE THESE, WHICH ARE NOT SHOWN BECAUSE IT IS NOT CERTAIN WHICH FILE IS MEANT"
_MISSING_TEXT = {
    Around.TEXT: "What {place} takes in there with #include, {file}, did not fit.",
    Around.MEMBERS: "{file} did not fit. The #include at {place} takes members of a class from there, so their types, "
                    "sizes, initial values and functions are not known, and neither is the size of the class.",
    Around.VALUES: "{file} did not fit. The #include at {place} takes values of an enumeration from there, so these "
                   "values and those that follow them in the enumeration are not known.",
}
_REFERENCE = re.compile(r"(.+?):([1-9]\d{0,8})(?:-([1-9]\d{0,8}))?")
_NAMES_IN = re.compile(r"([^\s:]+\.\w+)(?::\s*|\s+)(\S.*)", re.DOTALL)
_LAMBDA = re.compile(r"\((?:unnamed|lambda)[^()]*\)::operator\(\)")
_HAND_ON = "THESE NAME THE FUNCTION WITHOUT CALLING IT, SO THEY MAY GIVE IT TO A LIBRARY THAT CALLS IT"
_IN_TABLE = "NAMED OUTSIDE EVERY FUNCTION, SUCH AS IN A TABLE, SO CODE THAT READS THIS MAY GIVE IT TO A LIBRARY THAT CALLS IT"
# A name that no call follows, also with template arguments, and whether a scope stands before it.
_PASSED_ON = re.compile(r"(::\s*)?\b([A-Za-z_]\w*)\b"
                        r"(?!\s*(?:<[^<>;(){}]*(?:<[^<>;(){}]*>[^<>;(){}]*)*>)?\s*\()")
# What the compiler calls the code that makes a unit's global objects before main, and that destroys their arrays.
_INITIALIZER = "__cxx_global_var_init"
_START_UP = (_INITIALIZER, "__cxx_global_array_dtor", "_GLOBAL__")
_STARTS_THREAD = re.compile(r"thread_?(?:create|new|start|spawn)|create_?thread|thrd_create|_M_start_thread|_beginthread"
                            r"|GOMP_parallel|__kmpc_fork_call", re.IGNORECASE)
_HANDLES_SIGNALS = re.compile(r"(?:bsd_|__sysv_)?signal|sigaction|sigset|timer_create|SetConsoleCtrlHandler")


def _readable(line: str) -> str:
    return "".join(ch if ch.isprintable() or ch == "\t" else f"<U+{ord(ch):04X}>" for ch in line)


class SourceFiles:
    """The target's files and those that its build generated, as lines that can be put in a request."""

    def __init__(self, root: Path, generated: Mapping[str, bytes] = MappingProxyType({})) -> None:
        self.tree = SourceTree(root).including(generated)
        self._generated = tuple(sorted(generated))
        self._root = Path(root).resolve(strict=True)
        self._lines: dict[str, tuple[str, ...] | None] = {}
        self._taken_in: dict[tuple[str, Around], tuple[tuple[int, str, Around, str | None, bool], ...]] = {}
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
            file = self._included(path, found[1], found[2])[0] if found else None
            if file is not None:
                yield file

    def _included(self, path: str, quoted: str | None, other: str) -> tuple[str | None, bool]:
        """The file that an include means, and whether it is certain that no other folder has another one."""
        beside = posixpath.normpath(posixpath.join(posixpath.dirname(path), quoted or other))
        if quoted and self.tree.content(beside) is not None:
            return beside, True
        matches = self._matching(quoted or other)
        return (matches[0], matches[0] in self._generated) if len(matches) == 1 else (None, False)

    def _matching(self, name: str) -> list[str]:
        name = posixpath.normpath(name)
        return [row for row in self._named(posixpath.basename(name)) if f"/{row}".endswith(f"/{name}")]

    def not_followed(self, path: str) -> Iterator[tuple[int, str]]:
        """The includes for which ``included`` has no file, with the reason, but not those of a library."""
        for number, line in enumerate(self.lines(path) or (), 1):
            found = _ANY_INCLUDE.match(line)
            if found is None or (known := _INCLUDE.match(line)) and self._included(path, known[1], known[2])[0]:
                continue
            files = self._matching(found[1][1:-1])
            if files or found[1][0] == '"':
                yield number, f"{found[1]} in {path} ({' or '.join(files[:5]) or 'not in the source'})"

    def taken_in(self, path: str, around: Around) -> tuple[tuple[int, str, Around, str | None, bool], ...]:
        """The includes that put their text into the middle of something, such as the rows of a table.

        Each has its line, what it names and stands in, the file that it means and whether that is certain.
        ``around`` is what the text of ``path`` is itself taken into.
        """
        if (path, around) not in self._taken_in:
            rows = list[tuple[int, str, Around, str | None, bool]]()
            for line, name, inside in text_includes("\n".join(self.lines(path) or ()), around):
                found = _INCLUDED_FILE.fullmatch(name)
                rows.append((line, name, inside, *(self._included(path, found[1], found[2]) if found else (None, False))))
            self._taken_in[path, around] = tuple(rows)
        return self._taken_in[path, around]

    def _named(self, name: str) -> list[str]:
        if self._by_name is None:
            self._by_name = {}
            for folder, inner, files in os.walk(self._root):
                inner[:] = sorted(row for row in inner if row != ".git")
                place = Path(folder).relative_to(self._root)
                for file in files:
                    self._by_name.setdefault(file, []).append((place / file).as_posix())
            for path in self._generated:
                found = self._by_name.setdefault(posixpath.basename(path), [])
                if path not in found:
                    found.append(path)
        return self._by_name.get(name, [])


@dataclass(slots=True)
class Code:
    """One model's contract and manifest, with the functions and files of the same snapshot.

    ``limit`` is the number of source characters one request may show. ``access`` says which compiled
    functions can change the objects that a fact is about, and ``threads`` what other threads can write.
    """

    contract: ComponentContract
    manifest: ModelManifest
    graph: CallGraph
    files: SourceFiles
    limit: int
    access: ObjectAccess | None = None
    threads: ThreadAccess | None = None
    _callees: dict[str, tuple[str, ...]] = field(init=False)
    _places: dict[str, frozenset[tuple[int, int]]] = field(init=False)
    _outside: dict[str, tuple[int, ...]] = field(init=False, default_factory=dict)
    _signatures: Signatures | None = field(init=False, default=None)
    _sure: dict[str, set[str]] | None = field(init=False, default=None)
    _handing: dict[str, set[str]] | None = field(init=False, default=None)
    _tables: dict[str, list[tuple[str, int]]] | None = field(init=False, default=None)
    _compiled: frozenset[str] | None = field(init=False, default=None)

    def __post_init__(self) -> None:
        problems = check_manifest(self.manifest, self.contract)
        if problems:
            raise ValueError(problems[0])
        inventory = self.graph.inventory
        if inventory.ref != self.manifest.inventory:
            raise ValueError("the model was made from a different inventory")
        if self.access is not None and self.access.inventory != inventory.ref:
            raise ValueError("what can change the objects was worked out for a different inventory")
        if self.access is not None and not {key for fact in self.access.facts for key in (
                *fact.listed, *fact.around, *(row.key for row in fact.functions))} <= self.graph.rows.keys():
            raise ValueError("what can change the objects names a function that the inventory does not have")
        if self.threads is not None and self.threads.inventory != inventory.ref:
            raise ValueError("what other threads can write was worked out for a different inventory")
        keys = {row.function_id: row.key for row in self.manifest.functions}
        self._callees = {row.key: tuple(keys[name] for name in row.callees if name in keys)
                         for row in self.manifest.functions}
        self._places = places_of(inventory)

    def key(self, function_id: str) -> str | None:
        row = self.manifest.function(function_id)
        return None if row is None else row.key

    def called_in_model(self, key: str) -> tuple[str, ...]:
        """The functions the model says one function calls."""
        return self._callees.get(key, ())

    def signatures(self) -> Signatures:
        """What the target's functions can get, read from every file they are in and the headers those name."""
        if self._signatures is None:
            texts: dict[str, tuple[str, ...]] = {}
            included: dict[str, tuple[str, ...]] = {}
            pending = [row.source_path for row in self.graph.inventory.functions if row.in_target and row.source_path]
            while pending:
                path = pending.pop()
                if path not in texts:
                    texts[path], included[path] = self.files.lines(path) or (), tuple(self.files.included(path))
                    pending += included[path]
            self._signatures = Signatures(self.graph, texts, included)
        return self._signatures

    def sure_callers(self, key: str) -> frozenset[str]:
        """The functions with a direct call and, for a lambda, the one it is written in, which sets what it captures.

        A call through a pointer counts as a call to every function whose address is taken. Those callers
        are missing here.
        """
        if self._sure is None:
            sure, by_file = dict[str, set[str]](), dict[str, list[FunctionFingerprint]]()
            for row in self.graph.inventory.functions:
                for callee in row.callees:
                    sure.setdefault(callee, set()).add(row.key)
                if row.in_target and row.source_path is not None and not row.compiler_generated:
                    by_file.setdefault(row.source_path, []).append(row)
            for row in self.graph.inventory.functions:
                if row.source_path in by_file and _LAMBDA.search(row.qualified_name):
                    around = [item for item in by_file[row.source_path] if _spans(item, row) and not _spans(row, item)]
                    inner = min(((item.end_line or 0) - (item.start_line or 0) for item in around), default=0)
                    sure.setdefault(row.key, set()).update(
                        item.key for item in around if (item.end_line or 0) - (item.start_line or 0) == inner)
            self._sure = sure
        return frozenset(self._sure.get(key, ()))

    def handing_on(self, key: str) -> frozenset[str]:
        """The target's functions that name this one without calling it, so that they may give it to other code.

        A library can call what it is given, and no list of callers has that.
        """
        if self._handing is None:
            taken, self._handing = self._address_taken(), {}
            for row in self.graph.inventory.functions if taken else ():
                for name in self._named_only(row) & taken.keys():
                    for named in taken[name]:
                        if self._can_name(row.source_path, named):
                            self._handing.setdefault(named, set()).add(row.key)
        return frozenset(self._handing.get(key, ())) - {key}

    def _address_taken(self) -> dict[str, list[str]]:
        """The target's functions that a pointer can lead to, by how the source names them."""
        taken: dict[str, list[str]] = {}
        for row in self.graph.inventory.functions:
            if row.in_target and row.address_taken:
                for name in _named_as(row):
                    taken.setdefault(name, []).append(row.key)
        return taken

    def _can_name(self, path: str | None, key: str) -> bool:
        """C code has no name for a C++ function."""
        return path is not None and not (path.endswith(".c") and self.graph.rows[key].linkage_name.startswith("_Z"))

    def _named_only(self, row: FunctionFingerprint) -> set[str]:
        if not row.in_target or row.source_path is None or row.start_line is None:
            return set()
        lines = self.files.lines(row.source_path) or ()
        return _without_call("\n".join(lines[row.start_line - 1:row.end_line or row.start_line]))

    def passed_on(self, keys: Iterable[str]) -> tuple[str, ...]:
        """The target's functions that these name without calling them, such as a callback they hand over."""
        names = {name for key in keys for name in self._named_only(self.graph.rows[key])}
        return tuple(sorted(row.key for row in self.graph.inventory.functions if row.in_target and row.address_taken
                            and not names.isdisjoint(_named_as(row))))

    def in_tables(self, key: str) -> list[tuple[str, int]]:
        """Where a function is named outside every function without a call, such as in a table of handlers."""
        if self._tables is None:
            taken, self._tables = self._address_taken(), {}
            pending = sorted({row.source_path for row in self.graph.inventory.functions if row.in_target and row.source_path})
            paths = dict.fromkeys(pending)
            while pending:
                new = [path for path in self.files.included(pending.pop()) if path not in paths]
                paths.update(dict.fromkeys(new))
                pending += new
            for path in sorted(paths):
                text = self.files.lines(path) or ()
                for number in self.outside_functions(path):
                    line = text[number - 1].partition("//")[0]
                    if line.lstrip().startswith("*"):
                        continue
                    for named in {key for name in _without_call(line) & taken.keys() for key in taken[name]}:
                        if self._can_name(path, named):
                            self._tables.setdefault(named, []).append((path, number))
        return self._tables.get(key, [])

    def headers(self, path: str) -> list[str]:
        """The target's headers that a file includes, also through others."""
        return list(_nearest_first((path,), self.files.included))

    def outside_functions(self, path: str) -> tuple[int, ...]:
        """The lines of a file that do not belong to functions alone: includes, constants, types and globals."""
        if path not in self._outside:
            lines = self.files.lines(path) or ()
            own = function_lines("\n".join(lines), self._places.get(path, frozenset())).own
            self._outside[path] = tuple(number for number in range(1, len(lines) + 1) if number not in own)
        return self._outside[path]

    def taken_in(self, path: str, around: Around = Around.DECLARATIONS) -> list[tuple[int, str, Around, str | None]]:
        """The includes that complete the text around them: line, name, what they stand in, and file.

        The file is None if the source does not have it. The same goes for one that was only found by its name,
        unless compiled code comes from it: the build may have used another file with that name.
        """
        if self._compiled is None:
            self._compiled = frozenset(place.source_path for row in self.graph.inventory.functions for place in row.written_at)
        return [(line, name, inside, file if certain or file in self._compiled else None)
                for line, name, inside, file, certain in self.files.taken_in(path, around)]

    def words_outside_functions(self, path: str) -> set[str]:
        text = self.files.lines(path) or ()
        return {word for number in self.outside_functions(path) for word in re.findall(r"\w+", text[number - 1])}


def _named_as(row: FunctionFingerprint) -> frozenset[str]:
    """How C++ code writes a function to take its address. A member that gets an object needs its class for that."""
    name = split_name(row.qualified_name)[1].split("<", 1)[0]
    return frozenset({f"::{name}"} if row.receives_object else {name, f"::{name}"})


def _without_call(text: str) -> set[str]:
    return {("::" if scope else "") + name for scope, name in _PASSED_ON.findall(text)}


def _name(row: FunctionFingerprint) -> str:
    """The unit tells the compiled versions of one function apart."""
    return row.qualified_name if row.unit is None else f"{row.qualified_name} (compiled in {row.unit})"


def _spans(outer: FunctionFingerprint, inner: FunctionFingerprint) -> bool:
    first, last = outer.start_line, outer.end_line or outer.start_line
    return first is not None and last is not None and inner.start_line is not None and (
        first <= inner.start_line and (inner.end_line or inner.start_line) <= last)


def _listings(heading: str, names: list[str]) -> Iterator[str]:
    """All the names, in as many sentences as it takes."""
    for _ in range(_LISTS_IN_FULL - 1):
        size = count = 0
        while count < len(names) and (not count or size + len(names[count]) <= _LONGEST_LIST - len(heading)):
            size, count = size + len(names[count]) + 2, count + 1
        if count == len(names):
            break
        yield _listing(heading, names[:count])
        names = names[count:]
    yield _listing(heading, names)


def _listing(heading: str, names: list[str]) -> str:
    text = f"{heading}: {names[0]}"
    for number, name in enumerate(names[1:], 1):
        if len(text) + len(name) > _LONGEST_LIST:
            return f"{text}; and {len(names) - number} more."
        text += f"; {name}"
    return f"{text}."


def _nearest_first(start: Iterable[str], step: Callable[[str], Iterable[str]]) -> Iterator[str]:
    level = list(dict.fromkeys(start))
    seen = set(level)
    while level:
        level = sorted({item for key in level for item in step(key)} - seen)
        seen.update(level)
        yield from level


@dataclass(frozen=True, slots=True)
class _Group:
    """Functions that the question depends on. Those that are not shown are named under the heading.

    ``also`` names what else is missing from the list and has already been said in a note.
    """

    kind: SourceListKind
    heading: str
    belongs: Callable[[str], bool]
    settled: bool = False
    also: tuple[str, ...] = ()


class _Shown:
    """Lines collected for one request. What is added first is the last to be left out."""

    def __init__(self, code: Code) -> None:
        self._code = code
        self._lines: dict[str, set[int]] = {}
        self._size = 0
        self._notes: dict[str, None] = {}
        self._left: dict[tuple[str, int, int], str] = {}
        self._taken: dict[tuple[str, int], str] = {}
        self._tried: dict[str, None] = {}
        self._deeper: dict[str, None] = {}
        self.sure: dict[str, None] = {}
        self.passed_on: dict[str, None] = {}
        self.access: FactAccess | None = None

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
        self._tried.setdefault(key)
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
        for code in row.code_elsewhere if row is not None and row.in_target else ():
            self.lines(code.source_path, code.start_line, code.end_line, f"Code that {row.qualified_name}, {why}, contains")

    def functions(self, keys: Iterable[str], why: str) -> None:
        for key in keys:
            self.function(key, why)

    def below(self, start: Iterable[str], why: str, *, all_of_them: bool = True) -> None:
        """What these functions call, and what those call, as far as it fits, or only the first step.

        Few steps down, a large program reaches nearly all of its code. After the first step, a step is
        therefore shown whole or not at all, and one sentence says how many functions are missing.
        """
        graph = self._code.graph
        seen = {key for key in start if key in graph.rows}
        level, first = sorted({item for key in seen for item in graph.callees(key)} - seen), True
        while level:
            if not first and not (all_of_them and self._fit(level)):
                rest = (*level, *_nearest_first(level, graph.callees))
                self._deeper.update(dict.fromkeys(key for key in rest if graph.rows[key].in_target))
                return
            self.functions(level, why)
            seen.update(level)
            level, first = sorted({item for key in level for item in graph.callees(key)} - seen), False

    def _fit(self, keys: Iterable[str]) -> bool:
        wanted: dict[str, set[int]] = {}
        for row in map(self._code.graph.rows.__getitem__, keys):
            for code in row.written_at if row.in_target else ():
                wanted.setdefault(code.source_path, set()).update(range(code.start_line, code.end_line + 1))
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
        """A place written as ``path:line`` or ``path:first-last``, or functions named after their file.

        Any other reference is only text.
        """
        named = _NAMES_IN.fullmatch(text)
        if named and not _REFERENCE.fullmatch(text):
            words = set(re.findall(r"\w+", named[2]))
            self.functions((row.key for row in self._code.graph.inventory.functions if row.source_path == named[1]
                            and row.in_target and row.qualified_name.rsplit("::", 1)[-1] in words),
                           "which the assumption names")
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

    def all_outside_functions(self, path: str | None) -> bool:
        """Adds everything a file has outside functions. Says whether all of it is shown."""
        if path is None or self._code.files.lines(path) is None:
            return False
        if not self._add(path, self._code.outside_functions(path), self._code.limit):
            return False
        self._left.pop((path, 0, 0), None)
        return True

    def all_taken_in(self, paths: Iterable[str]) -> bool:
        """Adds what these files include in the middle of the text outside functions. Says whether that is enough."""
        return not self._take_in({path: set(self._code.outside_functions(path)) for path in paths})

    def text_not_shown(self) -> list[str]:
        """Adds what the lines shown include in the middle of something. Says what is missing to understand them."""
        return self._take_in(self._lines)

    def _take_in(self, lines: Mapping[str, set[int]]) -> list[str]:
        """Adds what these lines include in the middle of something, and names whatever is not shown.

        Returns what nobody can do without. More members of a class or values of an enumeration are not among
        it if their file is known, because the agent is told about them and can see whether one of them matters.
        """
        code, needed = self._code, list[str]()
        pending = [(path, Around.DECLARATIONS, numbers) for path, numbers in sorted(lines.items())]
        seen = set[tuple[str, Around]]()
        for path, around, numbers in pending:
            for line, name, inside, file in code.taken_in(path, around):
                if line not in numbers:
                    continue
                if file is None:
                    self._taken[path, line] = _unknown_text(path, line, name)
                    needed.append(self._taken[path, line])
                    continue
                if not self.all_outside_functions(file):
                    self._taken[path, line] = _MISSING_TEXT[inside].format(place=f"{path}:{line}", file=file)
                    if inside is Around.TEXT:
                        needed.append(self._taken[path, line])
                if (file, inside) not in seen:
                    seen.add((file, inside))
                    pending.append((file, inside, set(code.outside_functions(file))))
        return needed

    def _text_without_source(self) -> list[str]:
        """What the lines shown include in the middle of something, and what the source does not have."""
        return [_unknown_text(path, line, name) for path, shown in sorted(self._lines.items())
                for line, name, _, file in self._code.taken_in(path) if line in shown and file is None]

    def _not_followed(self) -> list[str]:
        """The other includes in the lines shown whose file is not known."""
        found = list[str]()
        for path, shown in sorted(self._lines.items()):
            said = {line for line, *_ in self._code.taken_in(path)}
            found += [text for line, text in self._code.files.not_followed(path) if line in shown - said]
        return found

    def callers(self, keys: Iterable[str], *, all_of_them: bool) -> None:
        graph = self._code.graph
        called = tuple(dict.fromkeys(key for key in keys if key in graph.rows))
        if not called:
            return
        for unit in graph.inventory.incomplete_units:
            self.note(f"{unit.path} could not be compiled, so callers in it are not known.")
        for key in called:
            if not graph.callers(key):
                self.note(f"Nothing in the source calls {_name(graph.rows[key])}.")
            if graph.rows[key].address_taken:
                self._address_taken(key)
        if all_of_them:
            sure = tuple(_nearest_first(called, lambda key: self._code.sure_callers(key) | self._code.handing_on(key)))
            passed_on = self._code.passed_on((*called, *sure))
            self.functions(sure, "which can reach the function in question")
            self.functions(passed_on, "which code that can reach the function in question passes on")
            self.sure.update(dict.fromkeys(sure))
            self.passed_on.update(dict.fromkeys(passed_on))
            self.functions(_nearest_first(called, graph.callers), "which can reach the function in question")
        else:
            self.functions(sorted({row for key in called for row in graph.callers(key)} - set(called)),
                           "which calls the function in question")
            handing_on = sorted({row for key in called for row in self._code.handing_on(key)} - set(called))
            self.functions(handing_on, "which hands on the function in question")
            self.sure.update(dict.fromkeys(handing_on))

    def _address_taken(self, key: str) -> None:
        """Says how code that no list of callers has could get to call a function."""
        code, name = self._code, _name(self._code.graph.rows[key])
        self.note(f"{name} may also be called through a pointer. Every function that makes such calls counts as a "
                  "caller here. A library that gets its address can call it too, and no list of callers has that.")
        handing, tables = code.handing_on(key), code.in_tables(key)
        if handing:
            self.note(_listing(f"{_HAND_ON} ({name})", [_place_of(code.graph.rows[item]) for item in sorted(handing)]))
        if tables:
            self.note(_listing(f"{_IN_TABLE} ({name})", [f"{path}:{line}" for path, line in tables]))
        for path, line in tables[:_CALLERS_NAMED]:
            last = min(line + _AROUND, len(code.files.lines(path) or ()))
            self.lines(path, max(1, line - _AROUND), last, f"What names {name} outside every function")
        if not handing and not tables:
            self.note(f"No place was found that names {name} without calling it. Its address is still in the compiled "
                      "code, as for a virtual function or a destructor, so a library that gets such an object can call it.")

    def _whole(self, key: str) -> bool:
        row = self._code.graph.rows[key]
        return (row.source_path is not None and row.start_line is not None
                and self._has(row.source_path, row.start_line, row.end_line or row.start_line))

    def _has(self, path: str, first: int, last: int) -> bool:
        return self._lines.get(path, set()).issuperset(range(first, last + 1))

    def rest_of(self, row: FunctionFingerprint) -> bool:
        """Whether the code is shown that a function has from elsewhere, such as the initial value of a member."""
        return not self._rest_missing(row)

    def _rest_missing(self, row: FunctionFingerprint) -> list[str]:
        return [f"{code.source_path}:{code.start_line}-{code.end_line}" for code in row.code_elsewhere
                if not self._has(code.source_path, code.start_line, code.end_line)]

    def _missing_part(self, row: FunctionFingerprint) -> str:
        """The function's name and place, and which part of it is not shown if the rest is."""
        parts = self._rest_missing(row) if self._whole(row.key) else []
        more = f" and {len(parts) - _CALLERS_NAMED} more places" if len(parts) > _CALLERS_NAMED else ""
        return _place_of(row) + (f", of which only the code at {', '.join(parts[:_CALLERS_NAMED])}{more} is missing"
                                 if parts else "")

    def called(self, but: Iterable[str]) -> set[str]:
        """What the functions shown call, directly or through code that has no source here. ``but`` are left out."""
        graph, found = self._code.graph, set[str]()
        pending = {key for key, row in graph.rows.items() if row.in_target and self._whole(key)}.difference(but)
        while pending:
            new = {item for key in pending for item in graph.callees(key)} - found
            found |= new
            pending = {key for key in new if not graph.rows[key].in_target or graph.rows[key].compiler_generated}
        return found

    def is_missing(self, key: str) -> bool:
        row = self._code.graph.rows.get(key)
        return (row is not None and row.in_target and not row.compiler_generated
                and not (self._whole(key) and self.rest_of(row)))

    def is_named(self, key: str) -> bool:
        """Whether something else already says that this function is missing."""
        return key in self._tried or key in self._deeper

    def _name_missing(self, groups: Iterable[_Group]) -> Iterator[tuple[_Group, list[str], list[str]]]:
        """For each group the functions in it that are not shown, those nearest first, and the lines that say so.

        A direct caller, or a function that one of them passes on, is named however long the list gets.
        """
        rows = self._code.graph.rows
        missing = {key: rows[key] for key in (*self._tried, *self._deeper) if self.is_missing(key)}
        for group in groups:
            certain, others = list[str](), list[str]()
            for key, row in tuple(missing.items()):
                if not group.belongs(key):
                    continue
                del missing[key]
                self._deeper.pop(key, None)
                if row.source_path is not None and row.start_line is not None:
                    self._left.pop((row.source_path, row.start_line, row.end_line or row.start_line), None)
                (certain if key in self.sure or key in self.passed_on else others).append(self._missing_part(row))
            lines = [*(_listings(group.heading, certain) if certain else ()),
                     *((_listing(group.heading, others),) if others else ())]
            yield group, [*certain, *others], lines

    def result(self, *groups: _Group, lists: Iterable[SourceList] = ()) -> Selection:
        """The lines, and what is missing. The missing functions of each group are named first, under its heading.

        ``lists`` are recorded as they are. Whatever is in no group is recorded as other code.
        """
        named, missing = list[str](), dict[SourceListKind, list[str]]()
        for group, names, said in self._name_missing(groups):
            named += said
            missing.setdefault(group.kind, []).extend((*names, *group.also))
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
        left = [*dict.fromkeys((*self._taken.values(), *self._text_without_source(), *self._left.values()))]
        if unclear := self._not_followed():
            left.append(_listing(_NOT_FOLLOWED, unclear))
        deeper = [key for key in self._deeper if key not in self._tried and self.is_missing(key)]
        recorded = (
            *(SourceList.of(kind, names, all(row.settled for row in groups if row.kind is kind))
              for kind, names in missing.items()),
            *lists,
            SourceList.of(SourceListKind.OTHER, (*left, *(_place_of(self._code.graph.rows[key]) for key in deeper))))
        if len(left) > _NAMED:
            left = [*left[:_NAMED], f"{len(left) - _NAMED} more parts of the source did not fit."]
        if deeper:
            left.insert(0, f"{len(deeper)} of the functions that are called only further down did not fit.")
        return tuple(excerpts), (*named, *self._notes, *left), recorded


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
    _symbols(code, shown, (name for name in code.manifest.function_names if f'"{name}"' in proposition.statement.source))
    for row in code.manifest.named_variables:
        if f'"{row.name}"' in proposition.statement.source:
            shown.note(f'The variable "{row.name}" is {row.qualified_name} ({row.source_type}, {row.size} bytes).')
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


def _symbols(code: Code, shown: _Shown, names: Iterable[str], others: Iterable[Code] = ()) -> None:
    """What the functions are called in the source that a condition names by their symbols, and where they are."""
    keys = {row.name: row.keys for where in (*others, code) for row in where.manifest.named_functions}
    said = False
    for name in dict.fromkeys(names):
        if name not in keys:
            shown.note(f'The model does not say which function "{name}" is.')
            continue
        found = [code.graph.rows[key] for key in keys[name]]
        versions = "; or ".join(_place_of(row) + _behind(code, row) for row in found[:_CALLERS_NAMED])
        more = f"; or {len(found) - _CALLERS_NAMED} more" if len(found) > _CALLERS_NAMED else ""
        shown.note(f'The function "{name}" ' + (
            f"is {versions}{more}." if found else "is defined outside the compiled program."))
        said = True
    if said:
        shown.note("is_function(p, ...) is false as soon as p is null or the address of a function that it does not name.")


def _place_of(row: FunctionFingerprint) -> str:
    return _name(row)[:300] + (f" ({row.source_path}:{row.start_line})" if row.in_target and row.source_path else "")


def _written_here(row: FunctionFingerprint) -> bool:
    return row.in_target and not row.compiler_generated


def _next_written(code: Code, start: Iterable[str], step: Callable[[str], Iterable[str]]) -> list[FunctionFingerprint]:
    """From ``start``, the nearest functions with source here, also behind generated and library code."""
    rows, start = code.graph.rows, frozenset(start)
    return [rows[key] for key in _nearest_first(
        sorted(start), lambda key: step(key) if key in start or not _written_here(rows[key]) else ())
        if _written_here(rows[key])]


def _behind(code: Code, row: FunctionFingerprint) -> str:
    """The target's functions that library code calls directly, such as the lambda in a std::function."""
    if _written_here(row):
        return ""
    found = _next_written(code, (row.key,), lambda key: code.graph.rows[key].callees)
    return f", which runs {', '.join(map(_place_of, found[:_CALLERS_NAMED]))}" if found else ""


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
    if (found := _with_threads(code, assumption)) is not None:
        return found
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
    for part, why in (("runs", "through which the call changes this memory"), ("function_ids", "during which the call is made")):
        shown.functions(dict.fromkeys(key for row in assumption.elsewhere for item in getattr(row, part)
                                      if (key := code.key(item)) is not None), why)
    _symbols(code, shown, _names_in(code, assumption, others), others.values())
    if not named:
        shown.functions(relying, "which relies on this")
    shown.declarations()
    groups = list[_Group]()
    if keepers is not None:
        having = _having(code, shown, assumption, listed)
        shown.below(having, "which code that has the object calls, and may hand it to")
        groups += _may_change(code, shown, having)
    direct, every = subjects(kind.DIRECT_CALLERS), subjects(kind.TRANSITIVE_CALLERS)
    duty = assumption.kind is AssumptionKind.CALLER_OBLIGATION
    shown.callers(direct, all_of_them=False)
    shown.callers(every, all_of_them=True)
    if duty:
        rows = code.graph.rows
        callers = {row for key in direct if key in rows for row in code.graph.callers(key)}
        callers.update(_nearest_first((key for key in every if key in rows), code.graph.callers))
        shown.below(callers, "which one of the callers calls", all_of_them=False)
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
    if assumption.kind is AssumptionKind.DATA_INVARIANT and (texts := shown.text_not_shown()):
        # What is stored in a table can stand in the rows that are not shown.
        if keepers is None:
            return shown.result(*groups, lists=(SourceList.of(SourceListKind.MAY_CHANGE, texts),))
        groups = [replace(row, also=(*row.also, *texts)) if row.kind is SourceListKind.MAY_CHANGE else row for row in groups]
    if not duty:
        return shown.result(*groups)
    whole = relying if subjects(kind.PROGRAM) else ()
    called, only_direct = {*direct, *every, *whole}, set(direct).difference(every)
    if not called:
        return shown.result(*groups)
    alone = not every and not subjects(kind.PROGRAM)
    groups += _brings(code, shown, called & code.graph.rows.keys(), alone=alone)
    unread = _unread_callers(code, shown, only_direct, called - only_direct)
    # Nobody can tell what shown callers pass on from a table whose rows are not shown.
    lists = (SourceList.of(SourceListKind.CALLER_WITHOUT_SOURCE, (*unread, *shown.text_not_shown())),)
    if only_direct:
        _part_of_callers(code, shown, only_direct)
        lists += (_further_up(code, shown, only_direct, alone=alone),)
    return shown.result(*groups, lists=lists)


def _with_threads(code: Code, assumption: ExternalAssumption) -> Selection | None:
    """The same for the assumption that no other thread interferes with one function, if the threads were followed.

    Without that, the functions of other threads have to be shown, and in a large program they do not fit.
    """
    relying = _relying(code, assumption.assumption_id)
    if code.threads is None or not assumption.assumption_id.startswith(_ONE_THREAD) or len(relying) != 1:
        return None
    ids = {row.function_id for row in code.manifest.functions if row.key == relying[0]}
    where = [row.main_path for row in code.contract.programs if row.function_ids is None or ids & set(row.function_ids)]
    notes = thread_notes(code.threads, code.graph.rows, relying[0], where)
    if notes is None:
        return None
    shown = _Shown(code)
    for text in notes.say:
        shown.note(text)
    shown.functions(relying, "which relies on this")
    shown.below(relying, "which the function in question calls", all_of_them=notes.settled)
    for key, why in notes.show.items():
        if key in code.graph.rows:
            shown.function(key, why)
    if not notes.settled:
        starting = {split_name(code.graph.rows[key].qualified_name)[0] for key, why in notes.show.items()
                    if why in (STARTS, RUNS_FIRST) and key in code.graph.rows}
        shown.functions(_members(code, starting - {""}), "a member of a class that starts or runs a thread")
        shown.below(relying, "which the function in question calls")
        shown.declarations()  # before the callers, because these can take all the room that is left
        shown.callers(relying, all_of_them=True)
    shown.declarations()
    unseen = [_place_of(code.graph.rows[key]) for key in notes.writers if shown.is_missing(key)]
    return shown.result(lists=(
        SourceList.of(SourceListKind.OTHER_WRITES, (*unseen, *notes.unlisted), settled=True),
        SourceList.of(SourceListKind.OTHER_THREADS, notes.unknown, settled=True)))


def _names_in(code: Code, assumption: ExternalAssumption, others: Mapping[str, Code]) -> Iterator[str]:
    """The functions that an assumption, or a condition resting on it, names for a pointer."""
    contracts = assumption.keepers.contracts if assumption.keepers else ()
    for where in (code, *(others[name] for name in contracts if name in others)):
        said = assumption if where is code else where.contract.assumption(assumption.assumption_id)
        texts = [said.lean_expr] if said is not None else []
        if said is not None and said.keepers is not None:
            texts += [row.lean_expr for row in said.keepers.wordings]
        texts += [need.lean_expr for row in where.contract.functions for need in row.preconditions
                  if assumption.assumption_id in need.assumption_ids]
        for text in filter(None, texts):
            yield from function_names(text)


def _does(code: Code, found: FunctionAccess) -> str:
    """What a function can do to the object, in words."""
    row = code.graph.rows[found.key]
    ways = [text for way, text in _WAYS.items() if way in found.ways]
    text = " and ".join(filter(None, (", ".join(ways[:-1]), *ways[-1:]))) + " it" if ways else "may change it"
    if AccessWay.UNCLEAR in found.ways:
        text += f", and part of it could not be followed ({', '.join(why[:200] for why in found.reasons[:3])})"
    source = "" if row.in_target and row.source_path else ", which has no source here,"
    return f"{_place_of(row)}{source} {text}"


def _having(code: Code, shown: _Shown, fact: ExternalAssumption, listed: list[str]) -> set[str]:
    """Shows and returns the functions that have the object a fact is about, or something it can be reached from.

    If the compiled code settles which functions can change the object and which ones call the listed functions,
    those are enough.
    """
    keepers = fact.keepers
    assert keepers is not None
    found = code.access.fact(code.contract.contract_id, fact.assumption_id) if code.access else None
    if found is not None and found.answers(fact.content_sha256, listed):
        shown.access = found
        return _settled(code, shown, found, _members(code, keepers.classes))
    known = code.signatures()
    classes = {split_name(name)[1] for name in keepers.classes} - {"(unnamed)"} or known.classes_of(listed)
    members, using = _members(code, keepers.classes), tuple(known.having(known.leading_to(classes)))
    shown.functions(members, "a member of the class in question")
    shown.callers(listed, all_of_them=False)
    shown.functions(using, "which uses the class in question, or something that leads to it")
    return {*listed, *members, *using,
            *(row for key in listed if key in code.graph.rows for row in code.graph.callers(key))}


def _settled(code: Code, shown: _Shown, found: FactAccess, members: list[str]) -> set[str]:
    rows = code.graph.rows
    keys = tuple(row.key for row in found.functions)
    shown.functions(keys, "which can change what this is about")
    shown.functions(members, "a member of the class in question")
    shown.functions(found.around, "in which the order of calls to the listed functions matters")
    where = " and ".join(found.programs) or "the whole build"
    for text in (*_listings(f"{_ALL_THAT_CHANGE}. Every pointer in the compiled code of {where} was followed",
                            [_does(code, row) for row in found.functions] or ["none"]),
                 *_listings(f"{_ALL_AROUND}. They call a listed function, or can reach one while the condition may "
                            "not be true", [_place_of(rows[key]) for key in found.around]
                            + [f"code outside the build, which can call {_name(rows[key])[:300]}"
                               for key in found.called_outside] or ["none"])):
        shown.note(text)
    return {*found.listed, *keys}


def _may_change(code: Code, shown: _Shown, having: set[str]) -> tuple[_Group, ...]:
    """Of the functions not shown, those that can break a fact.

    If the compiled code does not settle which ones can, that is all but those that clearly handle plain values.
    If it does, some can still run the listed functions in the wrong order.
    """
    kind = SourceListKind
    if shown.access is None:
        return (_Group(kind.MAY_CHANGE, _CAN_CHANGE, lambda key: key in having or not code.signatures().clear(key),
                       also=_not_compiled(code)),)
    changing = {row.key for row in shown.access.functions}
    return (_Group(kind.MAY_CHANGE, _CAN_CHANGE, changing.__contains__, settled=True),
            _Group(kind.CAN_CALL, _CAN_CALL, set(shown.access.around).__contains__, settled=True))


def _calling(code: Code, key: str) -> frozenset[str]:
    """The functions that call this one, directly or perhaps through a pointer, or that hand it to other code."""
    return frozenset(code.graph.callers(key)) | code.handing_on(key)


def _brings(code: Code, shown: _Shown, called: Iterable[str], *, alone: bool = False) -> tuple[_Group, ...]:
    """Of the functions not shown, those that can reach ``called``, and those that shown code calls.

    With ``alone`` a condition records nobody but the direct callers. Then only these count as callers here,
    because each of them has to make the condition true whoever calls it.
    """
    called = tuple(called)
    callers = ({row for key in called for row in _calling(code, key)} if alone
               else {*_nearest_first(called, code.graph.callers), *shown.sure})
    below = {*shown.called(but=called), *shown.passed_on}
    return (_Group(SourceListKind.CAN_CALL, _CAN_CALL, callers.__contains__, also=_not_compiled(code)),
            _Group(SourceListKind.IS_CALLED, _IS_CALLED, below.__contains__))


def _without_source(code: Code, called: Iterable[str]) -> list[str]:
    """The direct callers of ``called`` that the compiler made or that belong to a library.

    Those that name a function come before those that only make some call through a pointer.
    """
    rows, called = code.graph.rows, code.graph.rows.keys() & set(called)
    return sorted({row for key in called for row in code.graph.callers(key) if not _written_here(rows[row])},
                  key=lambda key: (called.isdisjoint(rows[key].callees), key))


def _starts_up(row: FunctionFingerprint) -> bool:
    return row.compiler_generated and row.linkage_name.startswith(_START_UP)


def _start_up_shown(code: Code, shown: _Shown, row: FunctionFingerprint) -> bool:
    """Adds the text that start-up code was made from. Says whether all of it is shown.

    A global object is written outside the functions of the unit's file or of a header it includes. The
    compiled code of its initializer says in which file, so that one has to be known and shown. The call can
    come from a macro or an alias in another header, so those that name something this code calls count too.
    A name that none of them has was written somewhere else, and an operator is called without its name.
    A file that one of these includes in the middle of something, such as a table, has to be shown as well.
    """
    path = row.source_path or row.unit
    if path is None or not shown.all_outside_functions(path):
        return False
    if row.linkage_name.startswith(_INITIALIZER):
        places = sorted({place.source_path for place in row.code_elsewhere})
        if not places or not all([shown.all_outside_functions(file) for file in places]):
            return False
    words = {name: code.words_outside_functions(name) for name in (path, *code.headers(path))}
    needed = set[str]()
    for called in (code.graph.rows[key] for key in row.callees if key in code.graph.rows):
        if not called.in_target or _starts_up(called):
            continue
        name = split_name(called.qualified_name)[1].split("<", 1)[0].lstrip("~")
        having = ({called.source_path} & words.keys() if _LAMBDA.search(called.qualified_name)
                  else {file for file in words if name in words[file]})
        if not having:
            return False
        needed |= having
    relied_on = [path, *sorted({*needed, *(place.source_path for place in row.code_elsewhere)} - {path})]
    return all([shown.all_outside_functions(file) for file in relied_on]) and shown.all_taken_in(relied_on)


def _unread_callers(code: Code, shown: _Shown, only_direct: set[str], every: set[str]) -> list[str]:
    """Names the callers that nobody can read and what runs them. Lists those that rule out a yes.

    For a duty of only the direct callers that is each of them. For one of every caller the code behind them
    counts too, at every step, so it is only those that nothing in the source runs by name, or that a pointer can
    reach as well. A library may call these, and nobody knows with what. So does one that passes on code from
    elsewhere that is not shown, such as a constructor with the initial values of members. The compiler's start-up
    code for global objects is no such caller if the text it was made from is shown, because what it passes on is
    written there.
    """
    rows, unknown = code.graph.rows, list[str]()
    unread = set(_without_source(code, only_direct))
    first = _without_source(code, only_direct | every)
    above = [key for key in _nearest_first(every & rows.keys(), lambda key: code.sure_callers(key) | code.handing_on(key))
             if not _written_here(rows[key]) and key not in first]
    direct, further = list[str](), list[str]()

    def by_start_up(key: str) -> bool:
        return any(_starts_up(rows[item]) for item in _nearest_first((key,), code.sure_callers))

    for number, key in enumerate((*first, *above)):
        behind, text = _next_written(code, (key,), code.sure_callers), _place_of(rows[key])
        counts = key in unread
        if _starts_up(rows[key]):
            seen = _start_up_shown(code, shown, rows[key])
            text += ", which makes or destroys global objects" + (
                "" if seen else ", and not all of the text it was made from is shown")
            counts = counts or not seen
        elif rows[key].address_taken and (behind or by_start_up(key)):
            text += (f", called by {_place_of(behind[0]) if behind else 'the code that makes global objects'} and perhaps "
                     "through a pointer, so it is not known what it passes on")
            counts = True
        elif not shown.rest_of(rows[key]):
            text += ", and not all of the code is shown that it has from elsewhere, such as the initial values of members"
            counts = True
        elif not behind and by_start_up(key):
            text += ", called by the code that makes global objects"
        elif not behind:
            guess = _next_written(code, (key,), code.graph.callers)
            text += (f", which may be called through a pointer, for example by {_place_of(guess[0])}" if guess
                     else ", which nothing in the source calls") + ", so it is not known what it passes on"
            counts = True
        elif number < _CALLERS_NAMED:
            more = f" and {len(behind) - _CALLERS_NAMED} more" if len(behind) > _CALLERS_NAMED else ""
            text += f", called by {', '.join(map(_place_of, behind[:_CALLERS_NAMED]))}{more}"
        if counts:
            unknown.append(text)
        if key in first:
            direct.append(text)
        elif counts:
            further.append(text)
    for heading, names in ((_NO_SOURCE, direct), (_NO_SOURCE_ABOVE, further)):
        if names:
            shown.note(_listing(heading, names))
    return unknown


def _part_of_callers(code: Code, shown: _Shown, called: Iterable[str]) -> None:
    """Names the direct callers whose own callers the condition records as well.

    Such a caller may hand on what it was given, because the decision is made again when one of its callers
    changes. The agent then asks these callers whether they do. A caller that nobody calls, or that recorded
    calls lead back to, stays in the question, so that somebody is always asked. So does one that something
    outside the source calls, or that is called through a pointer, because its callers do not tell all it gets.
    """
    recorded = code.graph.rows.keys() & set(called)
    above = {key: _calling(code, key) for key in recorded}

    def returns(key: str) -> bool:
        return any(key in above[item] for item in (key, *_nearest_first((key,), lambda item: above[item] & recorded)))

    calling = frozenset().union(*above.values())
    outside = {code.key(name) for row in code.contract.interfaces for name in row.calls}
    inner = sorted(key for key in recorded & calling if above[key] and not returns(key)
                   and key not in outside and not code.graph.rows[key].address_taken)
    for text in _listings(_PART_OF_CALLERS, [_place_of(code.graph.rows[key]) for key in inner]) if inner else ():
        shown.note(text)


def _unknown_text(path: str, line: int, name: str) -> str:
    return (f"What {path}:{line} takes in there with #include {name[:300]} is not in the source, or it is not certain "
            "which file that is.")


def _further_up(code: Code, shown: _Shown, called: Iterable[str], *, alone: bool) -> SourceList:
    """Who calls the direct callers of ``called``, for a condition that is only about these callers.

    They are named and not shown, because an answer must not rest on code that the condition does not record.
    They matter when a caller only hands on what it was given. Unless the condition is about these callers
    ``alone``, a function that did not fit is already named as one that can call the function.
    """
    callers = {row for key in code.graph.rows.keys() & set(called) for row in _calling(code, key)}
    names = [_place_of(row) for row in sorted(_next_written(code, callers, code.graph.callers), key=lambda row: row.key)
             if shown.is_missing(row.key) and (alone or not shown.is_named(row.key))]
    if names:
        shown.note(_listing(_CALLS_CALLER, names))
    return SourceList.of(SourceListKind.CALLS_CALLER, names)


def _not_compiled(code: Code) -> tuple[str, ...]:
    """Files whose functions are not known, so that one of them can be such a function."""
    return tuple(f"whatever is in {unit.path}, which could not be compiled"
                 for unit in code.graph.inventory.incomplete_units)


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
    return shown.result(*_brings(code, shown, (entry,)))


def for_reported_input(code: Code, claim: Claim, proposition: FrozenProposition, assumption: ExternalAssumption,
                       others: Mapping[str, Code] = {}) -> Selection:
    """What could bring the reported input to the checked function, although a condition says that it never comes.

    The places the finding names come first, because one path that delivers the input settles it. For a
    condition about a library its documentation decides, so what calls the function is not needed.
    """
    shown, graph = _Shown(code), code.graph
    stated = [key for item in proposition.stated_functions if (key := code.key(item)) is not None]
    about = tuple(dict.fromkeys(row.subject for row in assumption.describes
                                if row.kind in CODE_DEPENDENCIES and row.kind is not DependencyKind.PROGRAM))
    listed = _listed(code, assumption, others)
    for place in claim.locations:
        shown.place(place, "The finding")
    shown.functions(stated, "the checked function")
    for flow in claim.alert.data_flows if claim.alert else ():
        for step in flow:
            if step.location is not None:
                shown.place(step.location, "The finding")
    shown.functions(about, "which the condition is about")
    for text in assumption.source_refs:
        shown.reference(text)
    shown.functions(listed, "which the contract lists for this")
    shown.declarations()
    known, having = [key for key in (*stated, *about) if key in graph.rows], set[str]()
    if assumption.kind is not AssumptionKind.LIBRARY_BEHAVIOR:
        shown.callers(stated, all_of_them=True)
        if assumption.keepers is not None:
            having = _having(code, shown, assumption, listed)
        known += [*_nearest_first(known, graph.callers), *having]
    shown.below(known, "which one of these functions calls")
    shown.declarations()
    if assumption.kind is AssumptionKind.LIBRARY_BEHAVIOR:
        return shown.result()
    can_call, is_called = _brings(code, shown, (key for key in stated if key in graph.rows))
    return shown.result(can_call, *(_may_change(code, shown, having) if assumption.keepers else ()), is_called)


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
        words = {word for part in start.written_at
                 for line in (code.files.lines(part.source_path) or ())[part.start_line - 1:part.end_line]
                 for word in re.findall(r"\w+", line)}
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
    return shown.result(*_brings(code, shown, (key for key in keys if key in rows)))
