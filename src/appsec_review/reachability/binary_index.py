"""Turns the index of a linked binary into evidence for a program store. See docs/architecture/binary-evidence.md.

``peelf_index.py`` reads the index. This module finds the store function for each function of the binary and writes the rows.
In doubt it says less: a row is ``proven`` only if it's certain which functions the machine code belongs to. A direct call
is never left out for that reason: without a caller in the store, its row names the place in the binary instead. Without a
certain target, it has a row with every function that the target may be.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence, Set
from functools import lru_cache
from itertools import accumulate
import json
from pathlib import Path
import re
from typing import Any, NamedTuple, Protocol, TextIO

from .evidence import SCHEMA
from .export import COLUMNS
from .peelf_index import DIRECT, Absent, Callers, Code, PeelfIndex, Result, Site, Symbol
from .store import Program, clean_path, publish
from .tables import KEY_VERSION

# Columns of the export's functions. The rows have them only if the export was made with a version that writes them.
LINKAGE, COLUMN, FULL = "linkage_name", "column", "full_name"

SHARED = "; the linker may have joined several functions here"
WEAK = "; a function was recognised by its place and a part of its name"
UNSURE = "; the called function may be any of these, or none"
LAMBDAS = "; lambdas of one line can't be told apart"
LAMBDA = "<lambda>"
ONLY_HERE = "calls without a known list of targets that the export doesn't have as open calls at their place"
NO_CALLER = "calls without a known list of targets in code that may be of no function of the export"

# Why a caller has no certain function in the store, as its row says it. If several fit, the first one counts.
_UNNAMED = {
    "ambiguous": "several functions of the export fit the caller",
    "names_disagree": "the caller's place in the source has a function with another name",
    "other_name_there": "the caller's place in the source has a function with another name",
    "no_function_there": "the export has no function at the caller's place in the source",
    "uncertain_match": "the caller may be another function than the one at its place in the source",
    "joined_code": "the linker may have joined the caller with functions that the export doesn't have",
    "compiler_generated": "the compiler made the caller",
    "without_owner": "the binary doesn't say which function calls",
    "file_not_in_store": "the caller's source file isn't in the export",
    "without_source_line": "the caller has no place in the source",
}
_WHY = {reason: number for number, reason in enumerate(_UNNAMED, 1)}
_KINDS = {"compiler_generated": 1, "without_owner": 2, "file_not_in_store": 4, "without_source_line": 4}
_OTHER = 8
_KIND_NAMES = {1: "compiler_generated", 2: "without_owner", 4: "library", _OTHER: "other"}
_NAME_CHARS = 200

_Put = Callable[[dict[str, Any]], None]
_At = tuple[int, int, int]              # caller, file, line
_Caller = tuple[int, str, int, int]     # store function and "", or -1 - group and the lambda's name; file, line


class Index(Protocol):
    """What the converter needs to know about a binary."""

    tool: str
    tool_version: str
    binary: str
    binary_sha256: str
    symbols_sha256: str | None
    symbols: list[Symbol]
    code: dict[int, Code]

    def sites(self) -> Iterable[Site]: ...
    def gaps(self) -> dict[str, Any]: ...
    def closed_callers(self) -> Iterable[Callers]: ...
    def absent(self) -> Iterable[Absent]: ...


class _Function(NamedTuple):
    id: int
    key: str
    name: str           # as _normal() writes it, without parameters
    file: int
    start: int
    end: int
    generated: bool
    linkage: str
    column: int
    full: str           # the same with all template arguments, or empty


class _Match(NamedTuple):
    """The store functions that a function of the binary may be: several only for a lambda, and ``group`` is its group then.

    ``surely``: it is one of them. A function of a template can also be an instance that the store doesn't have.
    """

    functions: tuple[int, ...]
    exact: bool
    group: int = -1
    surely: bool = True


class _Group(NamedTuple):
    """The lambdas of one line and enclosing function. ``same``: the binary and the store have equally many."""

    names: frozenset[str]
    functions: tuple[int, ...]
    same: bool


class _Found(NamedTuple):
    """What some addresses are in the store. ``missing``: at least one isn't surely a function of the store.

    ``unsure``: for each such address, the functions that it may be. Those aren't in the other lists.
    """

    certain: tuple[int, ...]
    possible: tuple[int, ...]
    every: tuple[int, ...]
    missing: bool
    notes: str
    unsure: tuple[tuple[int, ...], ...]


class _Around:
    """Some functions of a file by their first line, to find those around a line without a look at each of them."""

    __slots__ = ("functions", "highest", "starts")

    def __init__(self, functions: list[_Function]) -> None:
        self.functions = sorted(functions, key=lambda function: function.start)
        self.starts = [function.start for function in self.functions]
        self.highest = list(accumulate((function.end for function in self.functions), max))     # the last line of those up to here

    def __call__(self, line: int) -> list[_Function]:
        found, at = [], bisect_right(self.starts, line) - 1
        while at >= 0 and self.highest[at] >= line:
            if self.functions[at].end >= line:
                found.append(self.functions[at])
            at -= 1
        return found


class _Namesakes:
    """The functions at one place whose names have the same last part. The instances of a template can be thousands of them."""

    __slots__ = ("by_full", "by_name", "by_scope", "linkage", "there")

    def __init__(self, there: list[_Function]) -> None:
        self.there = bool(there)
        self.linkage = any(function.linkage for function in there)
        self.by_name: dict[str, list[_Function]] = defaultdict(list)
        self.by_scope: dict[str, list[_Function]] = defaultdict(list)
        self.by_full: dict[str, list[_Function]] = defaultdict(list)
        whole = all(function.full for function in there)        # else the full names can't tell them apart
        for function in there:
            self.by_name[function.name].append(function)
            self.by_scope[_scope(function.name)].append(function)
            if whole:
                self.by_full[function.full].append(function)

    def similar(self, name: str) -> list[_Function]:
        """Those with the same scope, or where one of both lacks the outer names. A template's arguments must be the same."""
        own = _scope(name)
        found = list(self.by_scope.get(own, ()))
        if "<" not in own:
            for scope, functions in self.by_scope.items():
                if scope != own and "<" not in scope and (not scope or not own or _same_end(own, scope)):
                    found += functions
        return found


class _Row(NamedTuple):
    targets: tuple[int, ...]
    basis: str
    proven: bool
    complete: bool


class _Place:
    """The calls of one function at one line."""

    __slots__ = ("complete", "direct", "indirect", "pointers")

    def __init__(self) -> None:
        self.direct: set[int] = set()
        self.indirect: dict[tuple[str, bool], set[frozenset[int]]] = {}
        self.complete = True
        self.pointers = 0       # how many calls through a pointer


def convert(folder: Path | str, store: Path | str, output: Path | str, *, export: Path | str | None = None,
            windows_paths: bool = False) -> dict[str, Any]:
    """Write the evidence of the binary that peelf-index exported to ``folder``, and return the counts."""
    with PeelfIndex(folder) as index:
        return write_evidence(index, store, output, export=export, windows_paths=windows_paths)


def write_evidence(index: Index, store: Path | str, output: Path | str, *, export: Path | str | None = None,
                   windows_paths: bool = False) -> dict[str, Any]:
    output = Path(output)
    if output.exists():
        raise ValueError(f"{output} exists already")
    with Program(store) as program:
        details = _details(Path(export), program) if export else {}
        converter = _Converter(index, program, details, windows_paths or bool(program.meta.get("windows_paths")))
        partial = output.with_name(output.name + ".partial")
        try:
            with partial.open("w", encoding="utf-8", newline="\n") as stream:
                converter.write(stream)
            publish(partial, output)
        finally:
            partial.unlink(missing_ok=True)
        return converter.summary()


def _details(folder: Path, program: Program) -> dict[str, tuple[str, int, str]]:
    """Linkage name, column and full name by function key, as far as the export has them."""
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("key_version") != KEY_VERSION or manifest.get("database_sha256") != program.meta["origin"]:
        raise ValueError(f"the store wasn't made from the export {folder}")
    found = {}
    with (folder / "functions.jsonl").open(encoding="utf-8") as stream:
        for text in stream:
            row = json.loads(text)
            row = row if isinstance(row, dict) else dict(zip(COLUMNS["functions"], row, strict=False))
            if any(map(row.get, (LINKAGE, COLUMN, FULL))):
                found[row["key"]] = row.get(LINKAGE) or "", row.get(COLUMN) or 0, _without_parameters(_normal(row.get(FULL) or ""))
    return found


class _Converter:
    def __init__(self, index: Index, program: Program, details: dict[str, tuple[str, int, str]], windows_paths: bool) -> None:
        self.index, self.program = index, program
        self.calls: Counter[str] = Counter()
        self.rows: Counter[str] = Counter()
        self.open_calls: dict[str, int] = {}
        self.not_found: dict[str, int] = {}
        self._elsewhere: set[tuple[int, int]] = set()   # lines with a pointer call that wasn't given to a caller
        self._somewhere: set[int] = set()               # callers with such a call at an unknown line
        # By caller and kind of call, the calls that the store lacks as open calls, and the same for calls of one of several.
        self._only_here: Counter[tuple[int, str]] = Counter()
        self._only_among: Counter[tuple[frozenset[frozenset[int]], str]] = Counter()
        self._unsettled: set[int] = set()
        self._lists: dict[frozenset[int], tuple[int, ...]] = {}     # one object for each list of targets, so its id() names it
        self._sets: dict[int, tuple[str, int]] = {}     # by list of targets, the name of its set and _KINDS of its callers
        self._said: set[tuple[int, str]] = set()        # lists of unsure targets, and why their callers have no name
        self._run: tuple[tuple[int, ...], set[tuple[tuple[int, str], bool, int, int]]] = (), set()
        self._fold = str.lower if windows_paths else str
        self._paths: dict[int, str] = dict(program.store.execute("SELECT id,path FROM files"))
        self._by_path: dict[str, list[int]] = defaultdict(list)
        for number, path in self._paths.items():
            self._by_path[self._fold(path)].append(number)
        self.file = lru_cache(None)(self._file)
        self.at = lru_cache(100_000)(self._at)
        self.one = lru_cache(10_000)(lambda address: self._resolve(frozenset((address,))))
        self.unnamed = lru_cache(1000)(self._unnamed)
        self.resolve = lru_cache(None)(self._resolve)
        self.may_be = lru_cache(10_000)(self._may_be)
        self.namesakes = lru_cache(10_000)(self._namesakes)
        self.around = lru_cache(100_000)(self._functions_around)
        self._load(details)
        self._match_symbols()
        self._kinds = bytearray(max(self.functions, default=0) + 1)     # by store function, _KINDS of its callers without a name
        self._nameless = bytearray(len(index.symbols))                  # functions of the binary that are such callers

    # -- the store --------------------------------------------------------------------------------------
    def _file(self, path: str) -> int | None:
        """The store's file with the longest path that the binary's path ends with."""
        parts = self._fold(clean_path(path)).split("/")
        for start in range(len(parts)):
            if files := self._by_path.get("/".join(parts[start:])):
                return files[0] if len(files) == 1 else None
        return None

    def _load(self, details: dict[str, tuple[str, int, str]]) -> None:
        self.functions: dict[int, _Function] = {}
        named: dict[tuple[int, str], list[_Function]] = defaultdict(list)
        self._lambdas: dict[int, list[_Function]] = defaultdict(list)
        self._linkage: dict[str, list[int]] = defaultdict(list)
        by_file: dict[int, list[_Function]] = defaultdict(list)
        by_name: dict[str, set[int]] = defaultdict(set)
        spans: dict[int, set[tuple[int, int, str]]] = defaultdict(set)
        for number, key, name, file, start, end, generated in self.program.store.execute(
                "SELECT id,key,name,file,start_line,end_line,generated FROM functions WHERE has_body ORDER BY id"):
            function = _Function(number, key, _without_parameters(_normal(name)), file, start, end, generated == 1,
                                 *details.get(key, ("", 0, "")))
            self.functions[number] = function
            last = _last(function.name)
            if last == LAMBDA:
                self._lambdas[file].append(function)
            else:
                named[file, last].append(function)
            if function.linkage:
                self._linkage[function.linkage].append(number)
            by_file[file].append(function)
            by_name[_short(last)].add(number)
            if not function.generated:
                spans[file].add((start, end, last))
        self._by_name = {name: frozenset(found) for name, found in by_name.items()}
        self._around = {file: _Around(functions) for file, functions in by_file.items()}
        self._named = {place: _Around(functions) for place, functions in named.items()}
        self._spans = {file: sorted(found) for file, found in spans.items()}
        self._open: set[_At] = set(self.program.store.execute("SELECT DISTINCT function,file,line FROM unresolved"))
        self._open_calls: set[_At] = set(self.program.store.execute(
            "SELECT DISTINCT function,file,line FROM unresolved WHERE kind IN ('pointer','virtual')"))

    # -- functions of the binary and of the store -------------------------------------------------------
    def _match_symbols(self) -> None:
        symbols = self.index.symbols
        self.matches: list[_Match | None] = []
        reasons: list[str] = []
        lambdas: dict[tuple[int, int], set[Symbol]] = defaultdict(set)
        for symbol in symbols:
            match, reason = self._match(symbol)
            if reason == "lambda" and (file := self.file(symbol.path)) is not None:
                lambdas[file, symbol.line].add(symbol)
            self.matches.append(match)
            reasons.append(reason)
        self._drop_disputed(reasons)
        self.groups: list[_Group] = []
        found = self._match_lambdas(lambdas)
        for number, symbol in enumerate(symbols):
            if reasons[number] == "lambda":
                match = self.matches[number] = found.get(symbol)
                reasons[number] = "no_function_there" if match is None else "lambda_group" if match.group >= 0 else "matched"
        # The same function can be there with its own code and as inlined copies.
        counts = Counter({symbol[:3]: reason for symbol, reason in zip(symbols, reasons, strict=True)
                          if any(symbol)}.values())
        self.symbol_counts = {
            **{name: counts.pop(name, 0) for name in ("matched", "matched_by_part_of_the_name", "lambda_group", "ambiguous")},
            "unmatched": dict(sorted(counts.items()))}
        # For each function of the binary why the store may not have it, or 0, and whether its code can be that of others too.
        self._why = bytearray(
            (0 if match.surely else _WHY["uncertain_match"]) if match else
            _WHY["compiler_generated" if _GENERATED.search(symbol.name) else reason]
            for symbol, match, reason in zip(symbols, self.matches, reasons, strict=True))
        self._more = bytearray(len(symbols))
        for code in self.index.code.values():
            if code.linkage and _more_functions(code.linkage, [symbols[number].name for number in code.symbols]):
                for number in code.symbols:
                    self._more[number] = 1

    def _match(self, symbol: Symbol) -> tuple[_Match | None, str]:
        name = _normal(symbol.name)
        file = self.file(symbol.path) if symbol.path and symbol.line else None
        same = self._linkage.get(symbol.linkage, []) if symbol.linkage else []
        if len(same) > 1:
            return None, "ambiguous"
        if same:
            function = self.functions[same[0]]
            if (symbol.name and not symbol.name.startswith("?") and _last(name) != _last(function.name)
                    or file is not None and (file != function.file or not function.start <= symbol.line <= function.end)):
                return None, "names_disagree"
            return _Match((function.id,), True), "matched"
        if not symbol.path or not symbol.line:
            return None, "without_source_line"
        if file is None:
            return None, "file_not_in_store"
        if _last(name) == LAMBDA:
            return None, "lambda"
        namesakes = self.namesakes(file, _last(name), symbol.line)
        if symbol.linkage and namesakes.linkage:
            return None, "names_disagree"
        # The instances of a template have one place and one name. Only the full name tells them apart.
        full = namesakes.by_full.get(name) or namesakes.by_name.get(name, [])
        found = full or namesakes.similar(name)
        if len(found) == 1:
            surely = bool(full) or any(_same_end(name, other) for other in (found[0].name, found[0].full) if other)
            return _Match((found[0].id,), bool(full), surely=surely), "matched" if full else "matched_by_part_of_the_name"
        return None, "ambiguous" if found else "other_name_there" if namesakes.there else "no_function_there"

    def _namesakes(self, file: int, last: str, line: int) -> _Namesakes:
        named = self._named.get((file, last))
        return _Namesakes(named(line) if named else [])

    def _drop_disputed(self, reasons: list[str]) -> None:
        """Two functions of the binary aren't one function of the store, such as instances of a template."""
        claims: dict[int, set[tuple[str, bool]]] = defaultdict(set)
        linkage: dict[int, set[str]] = defaultdict(set)
        for symbol, match in zip(self.index.symbols, self.matches, strict=True):
            if match:
                claims[match.functions[0]].add((_normal(symbol.name), match.exact))
                if symbol.linkage:
                    linkage[match.functions[0]].add(symbol.linkage)
        for number, match in enumerate(self.matches):
            if match and (len(linkage[match.functions[0]]) > 1 or not match.exact and len(claims[match.functions[0]]) > 1):
                self.matches[number], reasons[number] = None, "ambiguous"

    def _match_lambdas(self, there: dict[tuple[int, int], set[Symbol]]) -> dict[Symbol, _Match]:
        """Lambdas have no name in the source. Those of one line are one group, unless their columns tell them apart.

        The binary has a different name for each lambda. It holds for this binary only, and says nothing about their order.
        """
        found: dict[Symbol, _Match] = {}
        for (file, line), symbols in sorted(there.items()):
            around = [function for function in self._lambdas.get(file, ()) if function.start <= line <= function.end]
            if not around:
                continue
            start = max(function.start for function in around)
            inner = [function for function in around if function.start == start]
            # The debug data has the line of the body. The body of a lambda around these could begin on this line too.
            accounted = all(any((file, before) in there for before in range(function.start, start))
                            for function in around if function.start < start)
            if by_column := _by_column(symbols, inner):
                found |= by_column
                continue
            scopes = {_scope(function.name) for function in inner}
            apart = all((scope := _scope(_normal(symbol.name))) and scope in scopes for symbol in symbols)
            by_scope: dict[str, tuple[list[Symbol], list[_Function]]] = defaultdict(lambda: ([], []))
            for symbol in sorted(symbols):
                by_scope[_scope(_normal(symbol.name)) if apart else ""][0].append(symbol)
            for function in inner:
                by_scope[_scope(function.name) if apart else ""][1].append(function)
            for members, functions in by_scope.values():
                if not members:
                    continue
                names = frozenset(symbol.name for symbol in members)
                same_count = accounted and len(names) == len(functions)
                if same_count and len(names) == 1:
                    match = _Match((functions[0].id,), True)
                else:
                    match = _Match(tuple(function.id for function in functions), same_count, len(self.groups),
                                   accounted and len(names) <= len(functions))
                    if not same_count:
                        self._unsettled.add(match.group)
                    self.groups.append(_Group(names, match.functions, same_count))
                found |= dict.fromkeys(members, match)
        return found

    # -- addresses --------------------------------------------------------------------------------------
    def _resolve(self, addresses: frozenset[int]) -> _Found:
        certain: set[int] = set()
        possible: set[int] = set()
        groups: dict[int, set[str]] = defaultdict(set)
        notes: set[str] = set()
        unsure: dict[int, tuple[int, ...]] = {}     # by id(), because the hash of a long tuple takes long each time
        missing = False
        for address in sorted(addresses):
            functions, shared, whole, others = self.at(address)
            missing |= not whole
            unsure.update((id(functions), functions) for functions in others)
            if shared and functions:
                notes.add(SHARED)
            for name, match in functions:
                if shared or not match.exact:
                    possible.update(match.functions)
                    if not match.exact:
                        notes.add(WEAK if match.group < 0 else LAMBDAS)
                elif match.group >= 0:
                    groups[match.group].add(name)
                else:
                    certain.update(match.functions)
        for group, names in groups.items():
            if names == self.groups[group].names:
                certain.update(self.groups[group].functions)
            else:
                possible.update(self.groups[group].functions)
                notes.add(LAMBDAS)
                self._unsettled.add(group)
        both = frozenset(certain | possible)
        return _Found(tuple(sorted(certain)), tuple(sorted(possible - certain)), self._list(both), missing, "".join(sorted(notes)),
                      tuple(functions for functions in unsure.values() if len(functions) > len(both) or not both.issuperset(functions)))

    def _list(self, functions: frozenset[int]) -> tuple[int, ...]:
        if (found := self._lists.get(functions)) is None:
            found = self._lists[functions] = tuple(sorted(functions))
        return found

    def _at(self, address: int) -> tuple[list[tuple[str, _Match]], bool, bool, tuple[tuple[int, ...], ...]]:
        """The functions at an address, whether the code may be that of several, and whether all of them are in the store.

        The last part is for the functions that aren't surely there: a list for each, with all that it may be.
        """
        code = self.index.code.get(address)
        if code is None:
            return [], False, False, ()
        others = self._others(code)
        found = [(self.index.symbols[number].name, match) for number in code.symbols if (match := self.matches[number])]
        whole = bool(code.symbols) and len(found) == len(code.symbols)
        if len(code.symbols) != 1 or len(code.linkage) > 1:
            found += [(name, _Match((same[0],), True)) for name in code.linkage if len(same := self._linkage.get(name, ())) == 1]
            return found, True, whole, others
        symbol = self.index.symbols[code.symbols[0]]
        surely_one = _belongs(code.linkage[0], symbol.name) if code.linkage else bool(symbol.path and symbol.line)
        return found, not surely_one, whole, others

    def _others(self, code: Code) -> tuple[tuple[int, ...], ...]:
        found = [functions for number in code.symbols if self.matches[number] is None for functions in self.may_be(number)]
        for name in _more_names(code.linkage, [self.index.symbols[number].name for number in code.symbols]):
            same = self._linkage.get(name, ())
            if len(same) != 1:      # else it's surely that one
                found += [frozenset(same)] if same else self._with_name(_short_names(name))
        return tuple({id(functions): functions for functions in map(self._list, filter(None, found))}.values())

    def _with_name(self, names: Iterable[str]) -> list[frozenset[int]]:
        """The functions of the store with one of these short names, anywhere: a list for each name, always the same object."""
        return [functions for name in sorted(names) if (functions := self._by_name.get(name))]

    # -- calls ------------------------------------------------------------------------------------------
    def _collect(self, put: _Put) -> dict[_Caller, _Place]:
        """The calls by caller, file and line. Each lambda of a group is still a caller of its own here.

        Direct calls without such a place or without a caller in the store are written at once, so they take no memory.
        """
        places: dict[_Caller, _Place] = defaultdict(_Place)
        for site in self.index.sites():
            self.calls[site.kind] += 1
            if site.kind == "import" and not site.results:
                self.calls["import_without_name"] += 1
                self._count_without_place(site, set())
                continue
            if site.kind == "import" and not any(self._is_known(address) for result in site.results for address in result.targets):
                continue        # a function of a library
            if site.kind == "direct" and not site.results:
                self.calls["direct_without_target"] += 1
                self._count_without_place(site, set())
                continue
            if site.kind == "jump":
                self._collect_jump(site, put)
                continue
            callers, reason = self._callers(site)
            if proven := [result for result in site.results if result.proven]:
                self._write_callers(site, proven, {caller[:2] for caller in callers}, put)
            if reason:
                if not proven:
                    self.calls[f"left_out_{reason}"] += 1
                if site.kind == "indirect":
                    self._elsewhere.update((file, line) for path, line in site.lines if (file := self.file(path)) is not None)
                    self._somewhere.update(function for number in site.owners if not site.lines and (match := self.matches[number])
                                           for function in match.functions)
            if site.kind == "indirect":
                self._count_without_place(site, {caller[:2] for caller in callers})
            elif any(self._is_nameless(address) for result in site.results for address in result.targets):
                self._count_without_place(site, set())
            for caller in callers:
                place = places[caller]
                if site.kind != "indirect":
                    place.direct.update(*(result.targets for result in site.results))
                    continue
                place.pointers += 1
                place.complete &= site.complete
                for result in site.results:
                    place.indirect.setdefault((result.basis, result.proven), set()).add(result.targets)
        return places

    def _collect_jump(self, site: Site, put: _Put) -> None:
        """A jump to another function is a possible call, and one with an unknown target is an open call. It has no line."""
        for result in site.results:
            if not result.targets:
                self._count_without_place(site, set(), result.basis)
                self._somewhere.update(function for number in site.owners if (match := self.matches[number])
                                       for function in match.functions)
                continue
            self._write_callers(site, [result], set(), put)
            if any(self._is_nameless(address) for address in result.targets):
                self._count_without_place(site, set())

    def _is_known(self, address: int) -> bool:
        """Whether a function of the store is or may be there."""
        found = self.one(address)
        return bool(found.every or found.unsure)

    def _is_nameless(self, address: int) -> bool:
        """Whether nothing says which function is there, so it can be any. A function that only the store lacks has a name.

        If several functions share the code, each of them needs a name.
        """
        code = self.index.code.get(address)
        if code is None or not code.linkage and not code.symbols:
            return True
        return len(code.linkage) < len(code.symbols) and not all(self.index.symbols[number].name for number in code.symbols)

    def _count_without_place(self, site: Site, placed: set[tuple[int, str]], why: str = ONLY_HERE) -> None:
        """Count a call with unknown targets for each function that may make it and gets no row with a place for it.

        If the store may not have the caller, the call also counts for the whole binary: it can be to any function. A list of
        what the caller may be doesn't change that, because none of them has to be the caller.
        """
        callers = [number for number in site.owners if self.matches[number] is None or self._owner(number) not in placed]
        if site.around:
            callers += site.around
        if found := frozenset(functions for number in callers for functions in self.may_be(number)):
            self._only_among[found, why] += 1
        if self.unnamed(site.owners if site.around is None else site.around)[0] or not found and not placed:
            self.calls["open_calls_without_caller"] += 1

    def _may_be(self, number: int) -> tuple[frozenset[int], ...]:
        """The functions of the store that this one of the binary can be, also if nothing says which of them it is.

        A function with its name at its place is enough. Without one, the place can be wrong, and then its name counts, or the
        name, such as one that a macro made, and then its place counts. These are lists of their own, because a name can have
        thousands of functions: all that have only the name in common then share one list.
        """
        if match := self.matches[number]:
            return (frozenset(match.functions),)
        symbol = self.index.symbols[number]
        found: Set[int] = set(self._linkage.get(symbol.linkage, ())) if symbol.linkage else set()
        last = _last(_normal(symbol.name))
        names = {_short(last)} if symbol.name and not symbol.name.startswith(("?", "_Z")) else _short_names(symbol.name or symbol.linkage)
        if symbol.path and symbol.line and (file := self.file(symbol.path)) is not None:
            every, by_name = self.around(file, symbol.line)
            if there := [by_name[name] for name in names if name in by_name]:
                return (there[0] if len(there) == 1 and there[0] >= found else frozenset(found.union(*there)),)
            found = every if every >= found else found | every
        same = self._with_name(names)
        return (frozenset(found), *same) if found and not any(found <= functions for functions in same) else tuple(same)

    def _functions_around(self, file: int, line: int) -> tuple[frozenset[int], dict[str, frozenset[int]]]:
        """The functions around a line, and the same by their short names."""
        there = self._around.get(file)
        by_name: dict[str, set[int]] = defaultdict(set)
        for function in there(line) if there else ():
            by_name[_short(_last(function.name))].add(function.id)
        return frozenset().union(*by_name.values()), {name: frozenset(found) for name, found in by_name.items()}

    def _callers(self, site: Site) -> tuple[list[_Caller], str]:
        """Which function calls, and at which line. The code of joined functions can have a line for each of them."""
        if not site.lines:
            return [], "without_line"
        if not site.owners:
            return [], "without_owner"
        owners = {self._owner(number) for number in site.owners if self.matches[number]}
        if not owners:
            return [], "caller_not_in_store"
        found: list[_Caller] = []
        for owner, name in sorted(owners):
            functions = (owner,) if owner >= 0 else self.groups[-1 - owner].functions
            found += ((owner, name, file, line) for path, line in site.lines if (file := self.file(path)) is not None
                      and all(self._holds(function, file, line) for function in functions))
        if not found:
            return [], "line_not_in_caller"
        pairs = {(owner, (file, line)) for owner, _, file, line in found}
        if len({owner for owner, _ in pairs}) < len(pairs) or len({line for _, line in pairs}) < len(pairs):
            return [], "several_lines_or_callers"
        return found, ""

    def _owner(self, number: int) -> tuple[int, str]:
        """The start of a ``_Caller`` for a function of the binary that has a match."""
        match = self.matches[number]
        assert match
        return (match.functions[0], "") if match.group < 0 else (-1 - match.group, self.index.symbols[number].name)

    def _write_callers(self, site: Site, results: list[Result], placed: set[tuple[int, str]], put: _Put) -> None:
        """Write the callers of a call with known targets that get no row with a place.

        A caller in the store gets a row without a place: only the line is unknown or can't be right. If the store may not have
        the caller, a row says so with a key that no function has. The loader then keeps the targets open.
        """
        around = site.owners if site.around is None else site.around
        callers = [number for number in site.owners if not self._why[number] and self._owner(number) not in placed]
        if site.around:
            # This copy of the inlined code runs only as a part of the functions around it, and the store may not have that call.
            callers += [number for number in around if not self._why[number]]
        why, names = self.unnamed(around)
        if around != self._run[0]:
            self._run = around, set()
        for result in results:
            for address in result.targets:
                found = self.one(address)
                if found.missing:
                    self.calls["target_partly_in_store" if found.every else f"target_{self._why_no_function(address)}"] += 1
                if why and self._is_known(address):
                    self.calls[f"unnamed_caller_{why}"] += 1
                    for number in around:
                        self._nameless[number] |= self._why[number] > 0
                for targets in ((found.every,) if found.every else ()) + found.unsure:
                    self._write_calls(site, address, targets, result, callers, (why, names), put)

    def _write_calls(self, site: Site, address: int, targets: tuple[int, ...], result: Result, callers: list[int],
                     unnamed: tuple[str, str], put: _Put) -> None:
        """Write a call to these functions for each of its callers."""
        found, (why, names) = self.one(address), unnamed
        sure, text = targets is found.every, result.basis + (found.notes if targets is found.every else UNSURE)
        proven = sure and not found.possible and result.proven
        for number in callers:
            match = self.matches[number]
            assert match
            certain = proven and match.exact and match.group < 0
            # A possible call to the same functions doesn't make a certain one needless.
            if (pair := (self._owner(number), certain, *((0, address) if sure else (1, id(targets))))) not in self._run[1]:
                self._run[1].add(pair)
                if match.group >= 0:
                    self._unsettled.add(match.group)
                for function in match.functions:
                    self.calls["jump_rows" if site.kind == "jump" else "direct_without_place"] += 1
                    self._write_call(self.functions[function].key, address, targets, certain, text,
                                     LAMBDAS if match.group >= 0 else "" if match.exact else WEAK, put)
        if not why:
            return
        if not sure:
            if (id(targets), why) in self._said:        # another such row would say nothing new about these functions
                return
            self._said.add((id(targets), why))
        kind = _KINDS.get(why, _OTHER)
        self._write_call(self._place_in_binary(site, names), address, targets, proven and why != "uncertain_match", text,
                         "; " + _UNNAMED[why], put, site.lines)
        name, kinds = self._sets.get(id(targets), ("", 0))
        if not kinds & kind:        # a set can be long
            for target in targets:
                self._kinds[target] |= kind
            if name:
                self._sets[id(targets)] = name, kinds | kind

    def _write_call(self, caller: str, address: int, targets: tuple[int, ...], proven: bool, basis: str, note: str, put: _Put,
                    lines: tuple[tuple[str, int], ...] = ()) -> None:
        listed: dict[str, Any] = {"targets": [self.functions[target].key for target in targets]} if (
            len(targets) == 1 or id(targets) not in self._sets) else {}
        if len(targets) > 1:
            if listed:
                name = f"0x{address:x}" if targets is self.one(address).every else f"may be {len(self._sets)}"
                self._sets[id(targets)] = name, 0
                put({"kind": "target_set", "set": name, **listed})
            listed = {"target_set": self._sets[id(targets)][0]}
        file = self.file(lines[0][0]) if len(lines) == 1 else None
        self._put_call(put, caller, "" if file is None else self._paths[file], 0 if file is None else lines[0][1], listed, proven,
                       False, basis + (note if note not in basis else ""))

    def _put_call(self, put: _Put, caller: str, path: str, line: int, targets: dict[str, Any], proven: bool, complete: bool,
                  basis: str) -> None:
        put({"kind": "call_targets", "caller": caller, "path": path, "line": line, **targets, "complete": complete,
             "certainty": "proven" if proven else "candidate", "basis": basis})
        self.calls[f"rows_{'proven' if proven else 'candidate'}_{'complete' if complete else 'incomplete'}"] += 1

    def _unnamed(self, around: tuple[int, ...]) -> tuple[str, str]:
        """Why the store may not have every function that machine code belongs to, or nothing, and what to call them."""
        if not around:
            return "without_owner", ""
        reasons = {self._why[number] for number in around}
        # A joined function can lack its place in the source, so that is no sign of a library here.
        if any(self._more[number] for number in around) or len(around) > 1 and _WHY["without_source_line"] in reasons:
            reasons = reasons - {_WHY["without_source_line"]} | {_WHY["joined_code"]}
        if not (reasons := reasons - {0}):
            return "", ""
        missing = [number for number in around if self._why[number]]
        return tuple(_UNNAMED)[min(reasons) - 1], ("" if missing else "joined with ") + self._names(missing or around)

    def _names(self, numbers: Sequence[int]) -> str:
        first = self.index.symbols[numbers[0]]
        name = first.name or first.linkage or "code without a name"
        return name[:_NAME_CHARS] + (f" and {len(numbers) - 1} more" if len(numbers) > 1 else "")

    def _place_in_binary(self, site: Site, names: str) -> str:
        """The key of a caller that the store doesn't have. Keys of functions start with their version, so none is like this."""
        if not names and site.owners:
            names = "inlined " + self._names(site.owners)
        return "|".join(("binary", f"{self.index.binary} {self.index.binary_sha256[:12]}", f"0x{site.address:x}", names))

    def _why_no_function(self, address: int) -> str:
        code = self.index.code.get(address)
        if address < 0:
            return "imported"
        if code is None:
            return "without_function"
        return tuple(_UNNAMED)[self._why[code.symbols[0]] - 1] if code.symbols else "with_linkage_name_only"

    def _holds(self, function: int, file: int, line: int) -> bool:
        """Whether the line is in the function and in no other function inside it, such as a lambda."""
        own = self.functions[function]
        if own.file != file or not own.start <= line <= own.end:
            return False
        spans, name = self._spans.get(file, []), _last(own.name)
        for at in range(bisect_left(spans, (own.start,)), len(spans)):
            start, end, other = spans[at]
            if start > line:
                return True
            if end >= line and other != name:
                return False
        return True

    def _rows(self, place: _Place, exact: bool, is_open: bool, alone: bool) -> list[_Row]:
        """What is known about the calls of one place. ``alone``: no other pointer call can belong to it."""
        def basis(text: str, found: _Found) -> str:
            return text + found.notes + (WEAK if not exact and WEAK not in found.notes else "")

        rows = []
        if place.direct:
            found = self.one(next(iter(place.direct))) if len(place.direct) == 1 else self._resolve(frozenset(place.direct))
            whole = not (found.missing or found.possible or place.indirect or is_open)
            if found.certain and exact:
                rows.append(_Row(found.certain, DIRECT, True, whole))
            if loose := found.possible if exact else found.every:
                rows.append(_Row(loose, basis(DIRECT, found), False, False))
            rows += (_Row(targets, DIRECT + UNSURE + ("" if exact else WEAK), False, False) for targets in found.unsure)
        # One list must have everything that is called on the line.
        complete = place.complete and exact and alone and not place.direct and len(place.indirect) == 1
        for (method, proven), results in sorted(place.indirect.items()):
            found = self.resolve(next(iter(results)) if len(results) == 1 else frozenset().union(*results))
            sure = proven and exact and not found.missing and not found.possible
            if found.every or is_open:
                rows.append(_Row(found.every, basis(method, found), sure, complete and sure))
        return rows

    def _call_rows(self, places: dict[_Caller, _Place]) -> Iterator[tuple[int, int, int, _Row]]:
        groups: dict[_At, dict[str, _Place]] = defaultdict(dict)
        exact = {match.functions[0]: match.exact for match in self.matches if match and match.group < 0}

        def alone(function: int, file: int, line: int) -> bool:
            return (file, line) not in self._elsewhere and function not in self._somewhere

        for owner, name, file, line in sorted(places):
            place = places[owner, name, file, line]
            if owner < 0:
                groups[-1 - owner, file, line][name] = place
                continue
            rows = self._rows(place, exact[owner], (owner, file, line) in self._open, alone(owner, file, line))
            self._count_open((owner, file, line), rows, place.pointers)
            for row in rows:
                yield owner, file, line, row
        for (number, file, line), members in groups.items():
            group = self.groups[number]
            is_open = any((function, file, line) in self._open for function in group.functions)
            is_alone = all(alone(function, file, line) for function in group.functions)
            found = [self._rows(place, True, is_open, is_alone) for place in members.values()]
            if group.same and members.keys() == group.names and all(rows == found[0] for rows in found):
                rows = found[0]
            else:
                self._unsettled.add(number)
                rows = sorted({row._replace(basis=row.basis if LAMBDAS in row.basis else row.basis + LAMBDAS, proven=False,
                                            complete=False) for some in found for row in some})
            for function in group.functions:
                self._count_open((function, file, line), rows, sum(place.pointers for place in members.values()))
                for row in rows:
                    yield function, file, line, row

    def _count_open(self, at: _At, rows: Iterable[_Row], pointers: int) -> None:
        """The store must know of every pointer call that can have more targets, also if the source analysis doesn't have it."""
        if pointers and at not in self._open and not any(row.complete for row in rows):
            self._only_here[at[0], ONLY_HERE] += pointers

    # -- functions whose callers are known, and functions that aren't there -----------------------------
    def _known(self) -> list[tuple[int, Absent, bool]]:
        """Each store function whose callers are known, what is known, and whether the function itself is absent.

        For a function with code, ``Absent`` only holds the same facts by symbol instead of by address.
        """
        found: list[tuple[int, Absent, bool]] = []
        members: dict[int, dict[str, tuple[Any, ...]]] = defaultdict(dict)
        there = {function for code in self.index.code.values() for number in code.symbols if (match := self.matches[number])
                 for function in match.functions}

        def add(match: _Match, known: Absent, absent: bool) -> None:
            if match.group < 0:
                found.append((match.functions[0], known, absent))
            else:
                members[match.group][self.index.symbols[known.symbol].name] = known, absent

        for callers in self.index.closed_callers():
            functions, shared, whole, _ = self.at(callers.address)
            if shared or not whole or not functions[0][1].exact:
                self.calls["known_callers_without_certain_function"] += 1
            else:
                add(functions[0][1], Absent(self.index.code[callers.address].symbols[0], *callers[1:]), False)
        for known in self.index.absent():
            match = self.matches[known.symbol]
            if match is None or not match.exact or match.group < 0 and match.functions[0] in there:
                self.calls["known_absent_without_certain_function"] += 1
            else:
                add(match, known, True)
        for number, facts in sorted(members.items()):
            group = self.groups[number]
            same = {(self._caller_row(known), absent) for known, absent in facts.values()}
            if group.same and facts.keys() == group.names and len(same) == 1:
                known, absent = next(iter(facts.values()))
                found += ((function, known, absent) for function in group.functions)
            else:
                self._unsettled.add(number)
                self.calls["known_callers_without_certain_function"] += len(facts)
        return found

    def _caller_row(self, known: Absent) -> tuple[tuple[str, ...], tuple[str, ...] | None, int, int, str]:
        references, without = self._owners(known.references)
        inlined, unknown = self._owners(known.inlined_at or ())
        return (tuple(references), None if known.inlined_at is None or unknown else tuple(inlined), known.without_owner + without,
                known.image_gaps, known.basis)

    def _caller_rows(self, found: list[tuple[int, Absent, bool]]) -> Iterator[dict[str, Any]]:
        for function, known, absent in found:
            references, inlined, without_key, image_gaps, basis = self._caller_row(known)
            key = self.functions[function].key
            yield {"kind": "no_other_callers", "function": key, "references": references, "inlined_at": inlined,
                   "without_key": without_key, "image_gaps": image_gaps, "basis": basis}
            if absent:
                yield {"kind": "not_in_binary", "function": key, "inlined_at": inlined, "basis": basis}

    def _absent_calls(self, found: list[tuple[int, Absent, bool]]) -> Iterator[tuple[int, int, int, _Row]]:
        """An empty list for each open call of a function that isn't in the binary, not even as an inlined copy."""
        gone = {function: known.basis for function, known, absent in found if absent and known.inlined_at == ()}
        for function, file, line in sorted(self._open_calls):
            if function in gone:
                yield function, file, line, _Row((), gone[function], True, True)

    def _owners(self, symbols: Iterable[int]) -> tuple[list[str], int]:
        """The keys of those that are certainly one function of the store, and how many others there are."""
        certain: set[int] = set()
        groups: dict[int, set[str]] = defaultdict(set)
        others = 0
        for number in symbols:
            match = self.matches[number]
            if match is None or not match.exact:
                others += 1
            elif match.group < 0:
                certain.update(match.functions)
            else:
                groups[match.group].add(self.index.symbols[number].name)
        for group, names in groups.items():
            if names == self.groups[group].names:
                certain.update(self.groups[group].functions)
            else:
                self._unsettled.add(group)
                others += len(names)
        return [self.functions[number].key for number in sorted(certain)], others

    def _count_not_found(self) -> None:
        """Count the functions of the store without a body here. That proves nothing, so they get no row."""
        body, copy = set(), set()
        # Only the code of a function has a linkage name, never an inlined copy.
        own = {number for code in self.index.code.values() for number in code.symbols}
        own.update(number for number, symbol in enumerate(self.index.symbols) if symbol.linkage)
        for number, match in enumerate(self.matches):
            if match:
                (body if number in own else copy).update(match.functions)
        self.not_found = {"only_inlined_copies": len(copy - body), "not_matched": len(self.functions.keys() - body - copy)}

    # -- output -----------------------------------------------------------------------------------------
    def write(self, stream: TextIO) -> None:
        def put(row: dict[str, Any]) -> None:
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
            self.rows[row.get("kind", "")] += 1

        index, meta = self.index, self.program.meta
        put({"schema": SCHEMA, "build": meta["build"], "key_version": KEY_VERSION, "database_sha256": meta["origin"],
             "tool": index.tool, "tool_version": index.tool_version, "binary": index.binary, "binary_sha256": index.binary_sha256,
             "symbols_sha256": index.symbols_sha256, "open_calls_listed": True})
        self.rows.clear()
        with_row: set[_At] = set()
        with_targets: set[_At] = set()
        rows = list(self._call_rows(self._collect(put)))
        known = self._known()
        rows += self._absent_calls(known)
        shared = _shared(row.targets for *_, row in rows)
        written: set[int] = set()
        for caller, file, line, row in rows:
            number = shared.get(id(row.targets))
            keys = [self.functions[target].key for target in row.targets] if number is None or number not in written else []
            if number is not None and number not in written:
                put({"kind": "target_set", "set": number, "targets": keys})
                written.add(number)
            self._put_call(put, self.functions[caller].key, self._paths[file], line,
                           {"targets": keys} if number is None else {"target_set": number}, row.proven, row.complete, row.basis)
            if (place := (caller, file, line)) in self._open_calls:
                with_row.add(place)
                if row.targets:
                    with_targets.add(place)
        for found in self._caller_rows(known):
            put(found)
        for (lists, why), calls in self._only_among.items():
            self._only_here.update(dict.fromkeys(((caller, why) for caller in frozenset().union(*lists)), calls))
        for (caller, why), calls in sorted(self._only_here.items()):
            put({"kind": "open_call", "caller": self.functions[caller].key, "calls": calls, "basis": why})
        if hidden := self.calls["open_calls_without_caller"]:
            put({"kind": "open_calls_without_caller", "calls": hidden, "basis": NO_CALLER})
        put({"kind": "end", "rows": self.rows.total()})
        del self.rows["end"]
        self.open_calls = {"places": len(self._open_calls), "with_row": len(with_row), "with_targets": len(with_targets)}
        self._count_not_found()
        self._count_unnamed_callers()

    def _count_unnamed_callers(self) -> None:
        names = Counter(_normal(self.index.symbols[number].name) for number, used in enumerate(self._nameless) if used)
        there = Counter(function.name for function in self.functions.values() if function.name in names)
        self.unnamed_callers = {
            "functions": self._nameless.count(1), "name_once_in_export": sum(there[name] == 1 for name in names),
            "targets": {**{name: self._kinds.count(kind) for kind, name in _KIND_NAMES.items()},
                        "several": len(self._kinds) - self._kinds.count(0) - sum(map(self._kinds.count, _KIND_NAMES))}}

    def summary(self) -> dict[str, Any]:
        """The counts. ``open_calls``: places where the store has a pointer or virtual call whose targets it doesn't know."""
        return {
            "binary": self.index.binary, "binary_sha256": self.index.binary_sha256, "index": self.index.gaps(),
            "functions_of_binary": self.symbol_counts,
            "lambda_groups": {"several_lambdas": len(self.groups), "not_settled": len(self._unsettled)},
            "calls": dict(sorted(self.calls.items())), "unnamed_callers": self.unnamed_callers,
            "open_calls": self.open_calls, "rows": dict(sorted(self.rows.items())),
            "functions_without_a_body_here": self.not_found, "missing_in_export": {
                name: missing for name, field in ((LINKAGE, "linkage"), (COLUMN, "column"), (FULL, "full"))
                if (missing := sum(not getattr(function, field) for function in self.functions.values()))}}


def _by_column(symbols: set[Symbol], functions: list[_Function]) -> dict[Symbol, _Match] | None:
    """The lambdas of one line by their column, if that gives each lambda of the binary a function of its own.

    Otherwise the two sides may mean different places, such as the bracket and the body."""
    found: dict[Symbol, _Match] = {}
    names: dict[int, str] = {}
    for symbol in symbols:
        same = [function.id for function in functions if symbol.column and function.column == symbol.column]
        if len(same) != 1 or names.setdefault(same[0], symbol.name) != symbol.name:
            return None
        found[symbol] = _Match((same[0],), True)
    return found


def _shared(lists: Iterable[tuple[int, ...]]) -> dict[int, int]:
    """A number for each list that several calls have, by the identity of the object: most calls share one, and it can be long.

    A list with one target stays in its row, where it takes no more space than a name.
    """
    numbers: dict[tuple[int, ...], int] = {}
    known: dict[int, int] = {}
    uses: Counter[int] = Counter()
    for targets in lists:
        if len(targets) > 1:
            number = known.get(id(targets))
            if number is None:
                number = known[id(targets)] = numbers.setdefault(targets, len(numbers))
            uses[number] += 1
    return {found: number for found, number in known.items() if uses[number] > 1}


# -- names ----------------------------------------------------------------------------------------------
_SPELLING = tuple((re.compile(pattern), text) for pattern, text in (
    (r"\b(?:class|struct|enum|union)\s+", ""), (r"\bunsigned __int64\b", "unsigned long long"), (r"\b__int64\b", "long long"),
    (r"\btrue\b", "1"), (r"\bfalse\b", "0"), (r"\b(\d+)(?:[uU]?[iI]64|[uUlL]+)\b", r"\1"), (r"\s+", ""),
    (r"(?:`anonymous-?namespace'|\((?:unnamed|anonymous)namespace\)|\b__l\d+|`\d+')::", ""),
    (r"<lambda_\w+>::operator\(\)", LAMBDA), (r"(^|::)lambda_\d+(?=::|$)", r"\1" + LAMBDA)))


@lru_cache(200_000)
def _normal(name: str) -> str:
    """A qualified name, written the same way for the source and for the binary."""
    for pattern, text in _SPELLING:
        name = pattern.sub(text, name)
    return name


def _without_parameters(name: str) -> str:
    if match := re.match(r"(.*\boperator(?:\(\)|[^\w(]+))\(", name):
        return match[1]
    depth = 0
    for at, letter in enumerate(name):
        depth += (letter == "<") - (letter == ">")
        if letter == "(" and depth <= 0 and not name[:at].endswith("operator"):
            return name[:at]
    return name


@lru_cache(200_000)
def _split(name: str) -> tuple[str, str]:
    """The scope and the last part, without the last part's template arguments."""
    if name.endswith(LAMBDA):
        return name[:-len(LAMBDA)].removesuffix("::"), LAMBDA
    if match := re.search(r"(?:^|::)(operator\W.*)$", name):
        return name[:match.start()], match[1]
    depth, end = 0, len(name)
    for at in range(len(name) - 1, -1, -1):
        depth += (name[at] == ">") - (name[at] == "<")
        if depth:
            continue
        if name[at] == "<" and end == len(name) and name.endswith(">"):
            end = at
        if name.startswith("::", at):
            return name[:at], name[at + 2:end]
    return "", name[:end]


def _last(name: str) -> str:
    return _split(name)[1]


def _scope(name: str) -> str:
    return _split(name)[0]


def _same_end(one: str, other: str) -> bool:
    """For two names of one function: they're equal, or one lacks the outer names."""
    return one == other or one.endswith("::" + other) or other.endswith("::" + one)


# Functions without a counterpart in the source: initialisers of globals, deleting destructors, and the code of a catch or cleanup.
_GENERATED = re.compile(r"`(?!anonymous)(?:[a-z]+ [a-z]|adjustor|vcall)|\w\$\d+$|^_GLOBAL__|^__static_initialization_and_destruction")
# One function can have several linkage names: both kinds of deleting destructor, and an Itanium constructor for each use.
_VARIANT = re.compile(r"^\?\?_[EG]()|^(_Z.*[CD])[0-5](?=E)")


def _more_functions(linkage: Iterable[str], names: list[str]) -> bool:
    """Whether code has linkage names of functions that the debug data doesn't have there. Then the linker joined them."""
    return bool(_more_names(linkage, names))


def _more_names(linkage: Iterable[str], names: list[str]) -> list[str]:
    """Those linkage names, or all if they are too many for the functions there and nothing says which ones are too many."""
    found = {_VARIANT.sub(r"\1\2", name): name for name in linkage}
    if len(found) > len(names):
        return list(found.values())
    return [name for variant, name in found.items() if not variant.startswith("_Z")
            and not any(_belongs(variant, own) or _belongs(variant.removeprefix("_"), own) for own in names)]


def _belongs(linkage: str, name: str) -> bool:
    """Whether a linkage name can be the function's own. If the linker joined functions, it can be that of another."""
    match = re.match(r"\?(?:\?\$)?(\w+)@", linkage) or re.fullmatch(r"(\w+)", linkage)
    return not match or name.startswith("?") or match[1] == _last(_normal(name))


# The first sign of each operator by its code in a linkage name. One with a name, such as new, has none.
_SIGNS = {**dict.fromkeys(("2", "3", "B", "_U", "_V"), ""), **{f"_{number}": sign for number, sign in enumerate("/%><&|^")},
          **dict(zip("456789ACDEFGHIJKLMNOPQRSTUVWXYZ", "=><!=![-*+--+&-/%<<>>,(~^|&|*+-", strict=True))}
_ITANIUM_SIGNS = {code: sign for sign, codes in {
    "": "nw na dl da cv", "=": "aS eq", "+": "pl ps pL pp", "-": "mi ng mI mm pt pm", "*": "ml de mL", "/": "dv dV", "%": "rm rM",
    "&": "an ad aN aa", "|": "or oR oo", "^": "eo eO", "~": "co", "<": "ls lS lt le ss", ">": "rs rS gt ge", "!": "ne nt", "(": "cl",
    "[": "ix", ",": "cm"}.items() for code in codes.split()}
_PART = re.compile(r"([1-9]\d{0,3})|[CD][0-5]|A\d+_|L[a-z]n?[0-9a-f]+E|S[0-9A-Z]*_|T\d*_")


def _short(last: str) -> str:
    """The last part of a name for a search that must not miss any. Operators only have their first sign, because what follows
    can be template arguments, and those with a name can have that of a template parameter."""
    return last if not last.startswith("operator") else last[:9] if re.match(r"operator\W", last) else "operator"


@lru_cache(200_000)
def _short_names(linkage: str) -> frozenset[str]:
    """The short names that a function with this linkage name can have, or more."""
    found = {LAMBDA} if "<lambda" in linkage or linkage.startswith("_Z") and "Ul" in linkage else set()
    if linkage.startswith("_Z"):
        # A name can end with a digit, and then the length of the next one follows, so a length can start at each digit.
        names = {linkage[size.end(1):size.end(1) + int(size[1])] for size in re.finditer(r"(?=([1-9]\d{0,3}))", linkage)}
        found.update(names)
        starts, seen = [2], set()
        while starts:       # the operators are between the names
            if (at := starts.pop()) >= len(linkage) or at in seen:
                continue
            seen.add(at)
            if (code := linkage[at:at + 2]) in _ITANIUM_SIGNS:
                found.add(f"operator{_ITANIUM_SIGNS[code]}")
            if not (part := _PART.match(linkage, at)):
                starts.append(at + 1)
                continue
            starts.append(part.end() + int(part[1] or 0))
            if part[1] and (linkage[part.end():part.end() + 1] in ("E", "_") or starts[-1] > len(linkage)):
                starts.append(part.end())       # it can also be the value of a template argument or the size of a vector
        if re.search(r"D[0-5]", linkage):
            found.update(f"~{name}" for name in names)
    elif linkage.startswith("?"):
        if operator := re.match(r"\?(?:\?\$)?\?(_?\w)", linkage):
            if operator[1] in _SIGNS:
                found.add(f"operator{_SIGNS[operator[1]]}")
            elif operator[1] in ("0", "1", "_G", "_E"):
                sign = "" if operator[1] == "0" else "~"
                found.update(sign + name for name in re.findall(r"(?<![A-Za-z_])([A-Za-z_]\w*)@", linkage[operator.end():]))
        elif name := re.match(r"\?(?:\?\$)?(\w+)@", linkage):
            found.add(name[1])
    elif name := re.match(r"@?(\w+)", linkage):
        found.update((name[1], name[1].removeprefix("_")))
    return frozenset(found)
