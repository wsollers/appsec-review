"""Turns the index of a linked binary into evidence for a program store. See docs/architecture/binary-evidence.md.

``peelf_index.py`` reads the index. This module finds the store function for each function of the binary and writes the rows.
In doubt it says less: a row is ``proven`` only if it's certain which functions the machine code belongs to.
"""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from functools import lru_cache
import json
from pathlib import Path
import re
from typing import Any, NamedTuple, Protocol, TextIO

from .evidence import SCHEMA
from .export import COLUMNS
from .peelf_index import DIRECT, Absent, Callers, Code, PeelfIndex, Site, Symbol
from .store import Program, clean_path, publish
from .tables import KEY_VERSION

# Columns of the export's functions. The rows have them only if the export was made with a version that writes them.
LINKAGE, COLUMN, FULL = "linkage_name", "column", "full_name"

SHARED = "; the linker may have joined several functions here"
WEAK = "; a function was recognised by its place and a part of its name"
LAMBDAS = "; lambdas of one line can't be told apart"
LAMBDA = "<lambda>"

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
    """The store functions that a function of the binary may be: several only for a lambda, and ``group`` is its group then."""

    functions: tuple[int, ...]
    exact: bool
    group: int = -1


class _Group(NamedTuple):
    """The lambdas of one line and enclosing function. ``same``: the binary and the store have equally many."""

    names: frozenset[str]
    functions: tuple[int, ...]
    same: bool


class _Found(NamedTuple):
    """What some addresses are in the store. ``missing``: at least one is no function of the store."""

    certain: tuple[int, ...]
    possible: tuple[int, ...]
    every: tuple[int, ...]
    missing: bool
    notes: str


class _Row(NamedTuple):
    targets: tuple[int, ...]
    basis: str
    proven: bool
    complete: bool


class _Place:
    """The calls of one function at one line."""

    __slots__ = ("complete", "direct", "indirect")

    def __init__(self) -> None:
        self.direct: set[int] = set()
        self.indirect: dict[tuple[str, bool], set[frozenset[int]]] = {}
        self.complete = True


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
        self._unsettled: set[int] = set()
        self._fold = str.lower if windows_paths else str
        self._paths: dict[int, str] = dict(program.store.execute("SELECT id,path FROM files"))
        self._by_path: dict[str, list[int]] = defaultdict(list)
        for number, path in self._paths.items():
            self._by_path[self._fold(path)].append(number)
        self.file = lru_cache(None)(self._file)
        self.at = lru_cache(None)(self._at)
        self.resolve = lru_cache(None)(self._resolve)
        self._load(details)
        self._match_symbols()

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
        self._named: dict[tuple[int, str], list[_Function]] = defaultdict(list)
        self._lambdas: dict[int, list[_Function]] = defaultdict(list)
        self._linkage: dict[str, list[int]] = defaultdict(list)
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
                self._named[file, last].append(function)
            if function.linkage:
                self._linkage[function.linkage].append(number)
            if not function.generated:
                spans[file].add((start, end, last))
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
        counts = Counter({symbol[:3]: reason for symbol, reason in zip(symbols, reasons, strict=True)}.values())
        self.symbol_counts = {
            **{name: counts.pop(name, 0) for name in ("matched", "matched_by_part_of_the_name", "lambda_group", "ambiguous")},
            "unmatched": dict(sorted(counts.items()))}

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
        there = [function for function in self._named.get((file, _last(name)), ()) if function.start <= symbol.line <= function.end]
        if symbol.linkage and any(function.linkage for function in there):
            return None, "names_disagree"
        # The instances of a template have one place and one name. Only the full name tells them apart.
        full = [function for function in there if function.full == name] if all(function.full for function in there) else []
        full = full or [function for function in there if function.name == name]
        found = full or [function for function in there if _similar(name, function.name)]
        if len(found) == 1:
            return _Match((found[0].id,), bool(full)), "matched" if full else "matched_by_part_of_the_name"
        return None, "ambiguous" if found else "other_name_there" if there else "no_function_there"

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
                    match = _Match(tuple(function.id for function in functions), same_count, len(self.groups))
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
        missing = False
        for address in addresses:
            functions, shared, whole = self.at(address)
            missing |= not whole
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
        return _Found(tuple(sorted(certain)), tuple(sorted(possible - certain)), tuple(sorted(certain | possible)), missing,
                      "".join(sorted(notes)))

    def _at(self, address: int) -> tuple[list[tuple[str, _Match]], bool, bool]:
        """The functions at an address, whether the code may be that of several, and whether all of them are in the store."""
        code = self.index.code.get(address)
        if code is None:
            return [], False, False
        found = [(self.index.symbols[number].name, match) for number in code.symbols if (match := self.matches[number])]
        whole = bool(code.symbols) and len(found) == len(code.symbols)
        if len(code.symbols) != 1 or len(code.linkage) > 1:
            found += [(name, _Match((same[0],), True)) for name in code.linkage if len(same := self._linkage.get(name, ())) == 1]
            return found, True, whole
        symbol = self.index.symbols[code.symbols[0]]
        surely_one = _belongs(code.linkage[0], symbol.name) if code.linkage else bool(symbol.path and symbol.line)
        return found, not surely_one, whole

    # -- calls ------------------------------------------------------------------------------------------
    def _collect(self) -> dict[_Caller, _Place]:
        """The calls by caller, file and line. Each lambda of a group is still a caller of its own here."""
        places: dict[_Caller, _Place] = defaultdict(_Place)
        for site in self.index.sites():
            self.calls[site.kind] += 1
            if site.kind == "import":
                continue
            if site.kind == "direct" and not site.results:
                self.calls["direct_without_target"] += 1
                continue
            callers, reason = self._callers(site)
            if reason:
                self.calls[f"left_out_{reason}"] += 1
                if site.kind == "indirect":
                    self._elsewhere.update((file, line) for path, line in site.lines if (file := self.file(path)) is not None)
                    self._somewhere.update(function for number in site.owners if not site.lines and (match := self.matches[number])
                                           for function in match.functions)
            for caller in callers:
                place = places[caller]
                if site.kind == "direct":
                    place.direct.update(*(result.targets for result in site.results))
                    continue
                place.complete &= site.complete
                for result in site.results:
                    place.indirect.setdefault((result.basis, result.proven), set()).add(result.targets)
        return places

    def _callers(self, site: Site) -> tuple[list[_Caller], str]:
        """Which function calls, and at which line. The code of joined functions can have a line for each of them."""
        if not site.lines:
            return [], "without_line"
        if not site.owners:
            return [], "without_owner"
        owners = {(match.functions[0], "") if match.group < 0 else (-1 - match.group, self.index.symbols[number].name)
                  for number in site.owners if (match := self.matches[number])}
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
            found = self._resolve(frozenset(place.direct))
            whole = not (found.missing or found.possible or place.indirect or is_open)
            if found.certain and exact:
                rows.append(_Row(found.certain, DIRECT, True, whole))
            if loose := found.possible if exact else found.every:
                rows.append(_Row(loose, basis(DIRECT, found), False, False))
        # One list must have everything that is called on the line.
        complete = place.complete and exact and alone and not place.direct and len(place.indirect) == 1
        for (method, proven), results in sorted(place.indirect.items()):
            found = self.resolve(next(iter(results)) if len(results) == 1 else frozenset().union(*results))
            sure = proven and exact and not found.missing and not found.possible
            if found.every or is_open:
                rows.append(_Row(found.every, basis(method, found), sure, complete and sure))
        return rows

    def _call_rows(self) -> Iterator[tuple[int, int, int, _Row]]:
        groups: dict[_At, dict[str, _Place]] = defaultdict(dict)
        exact = {match.functions[0]: match.exact for match in self.matches if match and match.group < 0}
        places = self._collect()

        def alone(function: int, file: int, line: int) -> bool:
            return (file, line) not in self._elsewhere and function not in self._somewhere

        for owner, name, file, line in sorted(places):
            place = places[owner, name, file, line]
            if owner < 0:
                groups[-1 - owner, file, line][name] = place
                continue
            for row in self._rows(place, exact[owner], (owner, file, line) in self._open, alone(owner, file, line)):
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
                for row in rows:
                    yield function, file, line, row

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
            functions, shared, whole = self.at(callers.address)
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
        own = {number for code in self.index.code.values() for number in code.symbols}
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
             "symbols_sha256": index.symbols_sha256})
        self.rows.clear()
        with_row: set[_At] = set()
        with_targets: set[_At] = set()
        rows = list(self._call_rows())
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
            put({"kind": "call_targets", "caller": self.functions[caller].key, "path": self._paths[file], "line": line,
                 **({"targets": keys} if number is None else {"target_set": number}), "complete": row.complete, "certainty": "proven" if row.proven else "candidate", "basis": row.basis})
            self.calls[f"rows_{'proven' if row.proven else 'candidate'}_{'complete' if row.complete else 'incomplete'}"] += 1
            if (place := (caller, file, line)) in self._open_calls:
                with_row.add(place)
                if row.targets:
                    with_targets.add(place)
        for found in self._caller_rows(known):
            put(found)
        put({"kind": "end", "rows": self.rows.total()})
        del self.rows["end"]
        self.open_calls = {"places": len(self._open_calls), "with_row": len(with_row), "with_targets": len(with_targets)}
        self._count_not_found()

    def summary(self) -> dict[str, Any]:
        """The counts. ``open_calls``: places where the store has a pointer or virtual call whose targets it doesn't know."""
        return {
            "binary": self.index.binary, "binary_sha256": self.index.binary_sha256, "functions_of_binary": self.symbol_counts,
            "lambda_groups": {"several_lambdas": len(self.groups), "not_settled": len(self._unsettled)},
            "calls": dict(sorted(self.calls.items())), "open_calls": self.open_calls, "rows": dict(sorted(self.rows.items())),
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


def _similar(one: str, other: str) -> bool:
    """For names with the same last part: the scope is the same, or one of them lacks the outer names."""
    short, long = sorted((_scope(one), _scope(other)), key=len)
    return short == long or "<" not in long and (not short or long.endswith("::" + short))


def _belongs(linkage: str, name: str) -> bool:
    """Whether a linkage name can be the function's own. If the linker joined functions, it can be that of another."""
    match = re.match(r"\?(?:\?\$)?(\w+)@", linkage) or re.fullmatch(r"(\w+)", linkage)
    return not match or name.startswith("?") or match[1] == _last(_normal(name))
