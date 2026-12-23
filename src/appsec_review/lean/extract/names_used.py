"""Which code of a program uses certain functions and variables of a library.

A description of library code can hold only while nothing in the program does something else, such as giving a
stream its own buffer. This looks for the names that would do it: in every function that can run, in the first
contents of the variables those functions name, and in the libraries that become part of the program.

Naming a function counts as using it, whether the code calls it or stores its address. A part that can't be read
is listed as missing, so that nobody takes a name without a use there for one that is never used.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.component import Program as ContractProgram
from appsec_review.lean.determination.dependencies import callers_unseen
from appsec_review.lean.determination.model import ModelManifest
from appsec_review.lean.determination.searching import NameUse, ProgramSearch, why_not_met

from .debuginfo import variable_text
from .inventory import DEBUG_CALL, TOKEN, Key, Program, printable
from .llir import unquote
from .returning import place_of
from .uncaught import ASSEMBLY, Exceptions

#: They bring in code that no build shows.
LOADERS = ("dlmopen", "dlopen", "dlsym", "dlvsym")
#: Lists of functions that the program loader starts.
_LISTS = re.compile(r', section "\.(?:preinit_array|init_array|ctors|fini_array|dtors)')
_CONTINUED = re.compile(r"\s{3,}|\s*\]")
_DEBUG = re.compile(r"!dbg !(\d+)")
_SHOWN = 20
_REASONS = 5


@dataclass(frozen=True)
class LinkedFile:
    """A library file, or one object of an archive, with the searched names it imports and what it needs."""

    sha256: str
    imports: frozenset[str]
    needs: tuple[str, ...]
    missing: tuple[str, ...]


@dataclass(frozen=True)
class LibraryImports:
    """What the libraries of a build import. ``names`` are those that were looked for, ``always`` the files of
    every program, and ``homes`` those that define a symbol."""

    names: frozenset[str]
    always: tuple[str, ...]
    homes: Mapping[str, tuple[str, ...]]
    files: Mapping[str, LinkedFile]

    def linked(self, symbols: Iterable[str]) -> dict[str, LinkedFile]:
        """The files that become part of a program that needs these symbols."""
        found: dict[str, LinkedFile] = {}
        pending = deque([*self.always, *(name for symbol in symbols for name in self.homes.get(symbol, ()))])
        while pending:
            if (name := pending.popleft()) not in found:
                found[name] = self.files[name]
                pending += found[name].needs
        return found


@dataclass(frozen=True)
class _Mention:
    """One name in the code of a function. ``held_by`` is the variable whose first contents have it, if any."""

    name: str
    held_by: Key | None
    dbg: int | None

    @property
    def symbol(self) -> str:
        """The name that the linker sees. LLVM puts a 1 in front of one that the source gives in ``asm``."""
        return self.name.removeprefix("\x01")


class NamesUsed:
    """Searches the programs of one build. ``libraries`` can also say why they are not known."""

    def __init__(self, code: Exceptions, libraries: LibraryImports | str) -> None:
        self.code, self.program, self.libraries = code, code.program, libraries
        self._mentions: dict[Key, tuple[_Mention, ...]] = {}
        self._led: dict[Key, dict[str, Key | None]] = {}
        self._searched: dict[tuple[ContractProgram, tuple[str, ...], tuple[Key, ...]], ProgramSearch] = {}

    def searches(self, contract: ComponentContract, names: Collection[str],
                 functions: Mapping[str, str]) -> tuple[ProgramSearch, ...]:
        """One row for each program. ``functions`` has the inventory key of each modeled function of the contract."""
        if not names:
            return ()
        keys = {row.function_id: functions[row.function_id] for row in contract.functions if row.function_id in functions}
        found = []
        for item in contract.programs:
            asked = item, tuple(sorted(names)), tuple(
                self.program.by_key[key] for name, key in sorted(keys.items())
                if item.function_ids is None or name in item.function_ids)
            if asked not in self._searched:
                self._searched[asked] = self._search(*asked)
            found.append(self._searched[asked])
        return tuple(found)

    def _search(self, item: ContractProgram, names: tuple[str, ...], own: tuple[Key, ...]) -> ProgramSearch:
        bodies = self._reached(item.main_path, own)
        uses: dict[tuple[str, str], NameUse] = {}
        outside: set[str] = set()
        missing: list[str] = []
        if why := callers_unseen(item, self.code.graph):
            missing.append(f"For this program, {why}.")
        missing += [f"{unit} did not compile." for unit in sorted(self.program.incomplete)]
        missing += [f"{unit} has assembly outside its functions." for unit in sorted({unit for unit, _ in bodies})
                    if self.program.digests[unit].m.module_asm and self.code.has_assembly(unit)]
        for body in bodies:
            for found in self._mentioned(body):
                if self._is_outside(body[0] if found.held_by is None else found.held_by[0], found.name):
                    outside.add(found.name)
                if found.symbol in names:
                    use = self._use(body, found)
                    uses.setdefault((use.name, use.user), use)
        if loading := sorted(outside.intersection(LOADERS)):
            missing.append(f"The program uses {', '.join(loading)}, which can load code that is not known here.")
        for use in self._of_libraries(outside, names, missing):
            uses.setdefault((use.name, use.user), use)
        return ProgramSearch(item.program_id, item.main_path, names, tuple(uses[key] for key in sorted(uses)),
                             tuple(dict.fromkeys(printable(text) for text in missing)))

    def _reached(self, main_path: str, own: Iterable[Key]) -> tuple[Key, ...]:
        """Every function that can run: from ``main``, from the loader's lists, and from the contract's functions."""
        found = dict.fromkeys((*self.code.reached(main_path), *own))
        for unit, digests in self.program.digests.items():
            if unit == main_path or "main" not in digests.m.defines:
                for name, text in digests.m.globals_text.items():
                    if _LISTS.search(text):
                        found |= dict.fromkeys(self.code.held(unit, name))
        pending = deque(found)
        while pending:
            body = pending.popleft()
            read = self.code.read(body)
            for other in (*(x for site in read.sites for x in site.bodies), *(x for x, _ in read.used), *read.threads,
                          *(x for row in self._mentioned(body) for x in self.code.bodies(body[0], row.name))):
                if other not in found:
                    found[other] = None
                    pending.append(other)
        return tuple(found)

    def _mentioned(self, body: Key) -> tuple[_Mention, ...]:
        """The names in the code of a function, with those that the variables it names hold."""
        if body not in self._mentions:
            unit, symbol = body
            rows: dict[tuple[str, Key | None], _Mention] = {}
            for name, dbg in self._written(self.program.digests[unit].m.defines[symbol], symbol):
                for other, held_by in self._led_to(unit, name).items():
                    row = _Mention(other, held_by, dbg if held_by is None else None)
                    if (have := rows.get((other, held_by))) is None or have.dbg is None:
                        rows[other, held_by] = row
            self._mentions[body] = tuple(rows.values())
        return self._mentions[body]

    @staticmethod
    def _written(lines: list[str], own: str) -> Iterator[tuple[str, int | None]]:
        """The names in the text of a function, each with the debug location of its instruction."""
        for number, line in enumerate(lines):
            if DEBUG_CALL.match(line):
                continue
            place = _DEBUG.search(line)
            for after in lines[number + 1:] if number else ():
                if place or not _CONTINUED.match(after):
                    break
                place = _DEBUG.search(after)
            dbg = int(place[1]) if place and number else None
            for token in TOKEN.finditer(line):
                if token[0][0] == "@" and (name := _plain(token[0])) and (number or name != own):
                    yield name, dbg
            for code in ASSEMBLY.finditer(line):
                for word in re.findall(r"[\w$.]+", re.sub(r"\\[0-9A-F]{2}", " ", code[1])):
                    yield word, dbg

    def _led_to(self, unit: str, name: str) -> dict[str, Key | None]:
        """A name, and those that follow from it: what an alias stands for, and what a variable holds at first.

        Each of the latter comes with the variable that has it.
        """
        if (unit, name) not in self._led:
            out: dict[str, Key | None] = {name: None}
            seen = set[Key]()
            pending: list[tuple[str, str, Key | None]] = [(unit, name, None)]
            while pending:
                here, symbol, held_by = pending.pop()
                if (here, symbol) in seen:
                    continue
                seen.add((here, symbol))
                out.setdefault(symbol, held_by)
                m = self.program.digests[here].m
                if symbol in m.aliases:
                    pending.append((here, m.resolve(symbol), held_by))
                elif m.defines_global(symbol):
                    pending += [(here, other, (here, symbol)) for token in TOKEN.finditer(m.globals_text[symbol])
                                if token[0][0] == "@" and (other := _plain(token[0]))]
                elif symbol in m.globals_text:
                    pending += [(other, symbol, held_by) for other in self.code.variables.get(symbol, ())]
            self._led[unit, name] = out
        return self._led[unit, name]

    def _is_outside(self, unit: str, name: str) -> bool:
        """Whether only a library can define this name. One that may stay undefined doesn't count."""
        m = self.program.digests[unit].m
        if name in m.globals_text:
            text = m.globals_text[name]
            return not (m.defines_global(name) or name in self.code.variables or re.match(r"extern_weak\b", text))
        if name not in m.declares or self.program.resolve(unit, name):
            return False
        return " extern_weak " not in f" {m.declares[name].partition('@')[0]} "

    def _use(self, body: Key, found: _Mention) -> NameUse:
        if found.held_by is None:
            path, line = place_of(self.program, self.code.graph, self.code.origins, body, found.dbg)
            return NameUse(found.symbol, printable(self.code.name(body), 5000), path, line if path else None, None)
        unit, symbol = found.held_by
        shown, _ = variable_text(self.program.project.units[unit].module, symbol, self.program.places[unit].scope)
        return NameUse(found.symbol, printable(shown, 5000), unit, None, None)

    def _of_libraries(self, symbols: set[str], names: tuple[str, ...], missing: list[str]) -> Iterator[NameUse]:
        """The uses in the libraries that a program with these symbols gets. What stays open goes to ``missing``."""
        libraries = self.libraries
        if isinstance(libraries, str):
            missing.append(f"The libraries of the program were not searched: {libraries}.")
            return
        if unknown := sorted(set(names) - libraries.names):
            missing.append(f"The libraries of the program were not searched for {_some(unknown)}.")
        if homeless := sorted(symbols - libraries.homes.keys()):
            missing.append(f"No library of the build image has {_some(homeless)}, so the code behind that is not known.")
        for path, file in sorted(libraries.linked(symbols).items()):
            if file.missing:
                missing.append(f"The build image does not have {_some(file.missing)}, which {path} needs.")
            for name in names:
                if name in file.imports:
                    yield NameUse(name, path, None, None, file.sha256)


def unmet(contract: ComponentContract, manifest: ModelManifest) -> Iterator[str]:
    """What the searches of a component leave unproved, one text for all conditions with the same reasons."""
    found: dict[tuple[str, ...], list[str]] = {}
    for item in (*contract.assumptions, *manifest.generated_assumptions):
        if item.not_used and (reasons := why_not_met(item, contract, manifest.searches)):
            found.setdefault(reasons, []).append(item.assumption_id)
    for reasons, ids in found.items():
        more = [f"and {len(reasons) - _REASONS} more reasons"] * (len(reasons) > _REASONS)
        yield (f"nothing can be refuted with a description that needs {_some(ids)}: "
               + "; ".join([*reasons[:_REASONS], *more]))


def _plain(token: str) -> str | None:
    """The symbol of a token such as ``@"name"``, or None for one of the compiler's own."""
    name = unquote(token)
    return None if name.startswith("llvm.") else name


def _some(names: Iterable[str]) -> str:
    listed = tuple(names)
    more = f" and {len(listed) - _SHOWN} more" * (len(listed) > _SHOWN)
    return ", ".join(listed[:_SHOWN]) + more
