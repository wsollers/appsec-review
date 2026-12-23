"""Where the programs of a contract use or define functions and variables that descriptions of outside code rule out.

Some conditions are about a whole program, such as "nothing gives a stream its own buffer" or "the program has no
``operator new`` of its own". No function of the component shows whether they hold, and asking an agent would only
repeat what a search answers.
So the model job searches every program once, and what it found is part of the manifest.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Fields, optional_field
from .component import ComponentContract, ExternalAssumption, Program


@dataclass(frozen=True, slots=True)
class NameUse:
    """One use of a name in a program, or one definition of it.

    ``user`` is the function that uses it, or the variable whose first contents do, or the file of a linked
    library. For a definition it is the function or variable itself, or the linked file that has it.
    ``library_sha256`` is there for a library only.
    """

    name: str
    user: str
    source_path: str | None
    line: int | None
    library_sha256: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> NameUse:
        read = Fields(raw, where)
        result = cls(read.symbol("name"), read.text("user", 5000), read.optional("source_path", read.path),
                     read.optional("line", lambda name: read.integer(name, 1)),
                     read.optional("library_sha256", read.sha256))
        read.done()
        if result.source_path is None and result.line is not None or (
                result.library_sha256 is not None and result.source_path is not None):
            raise ValueError(f"{where} needs source_path for a line, and neither for a library")
        return result

    @property
    def place(self) -> str:
        if self.library_sha256 is not None:
            return f"the library {self.user}"
        line = f":{self.line}" if self.line is not None else ""
        return f"{self.user} in {self.source_path}{line}" if self.source_path else self.user


@dataclass(frozen=True, slots=True)
class DefinitionSearch:
    """Which of ``names`` a program defines, apart from what the libraries of every program define.

    ``missing`` says which parts could not be read, as in :class:`ProgramSearch`.
    """

    names: tuple[str, ...]
    found: tuple[NameUse, ...]
    missing: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> DefinitionSearch:
        read = Fields(raw, where)
        result = cls(read.scalars("names", "symbol", minimum=1),
                     read.items("found", NameUse.from_mapping, limit=100_000), read.scalars("missing", "text"))
        read.done()
        _only_searched(read, "found", result.found, result.names)
        return result


@dataclass(frozen=True, slots=True)
class ProgramSearch:
    """What a search of one program for ``names`` found: in the code that can run, and in what it links.

    ``missing`` says which parts could not be read. While it has an entry, a name without a use may still
    have one. ``definitions`` is the separate search for names that the program may not define.
    """

    program_id: str
    main_path: str
    names: tuple[str, ...]
    uses: tuple[NameUse, ...]
    missing: tuple[str, ...]
    definitions: DefinitionSearch | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ProgramSearch:
        read = Fields(raw, where)
        result = cls(read.identifier("program_id"), read.path("main_path"),
                     read.scalars("names", "symbol"),
                     read.items("uses", NameUse.from_mapping, limit=100_000), read.scalars("missing", "text"),
                     read.optional("definitions", lambda name: DefinitionSearch.from_mapping(
                         read.take(name), f"{where}.{name}")))
        read.done()
        if not result.names and result.definitions is None:
            raise read.fail("names", "needs a name, because nothing else was searched for")
        _only_searched(read, "uses", result.uses, result.names)
        return result


def _only_searched(read: Fields, field: str, rows: Iterable[NameUse], names: Iterable[str]) -> None:
    if other := sorted({row.name for row in rows}.difference(names)):
        raise read.fail(field, f"has {other[:5]}, which were not searched for")


@dataclass(frozen=True, slots=True)
class WantedNames:
    """The names that some conditions say nothing uses, and those that they say no program defines."""

    used: tuple[str, ...]
    defined: tuple[str, ...] = ()

    @classmethod
    def of(cls, assumptions: Iterable[ExternalAssumption]) -> WantedNames:
        rows = tuple(assumptions)
        return cls(tuple(sorted({item.name for row in rows for item in row.not_used})),
                   tuple(sorted({name for row in rows for name in row.not_defined})))

    def __bool__(self) -> bool:
        return bool(self.used or self.defined)


@dataclass(frozen=True, slots=True)
class SearchAnswer:
    """What the search of one program says about one ``program_code`` condition."""

    program: Program
    uses: tuple[NameUse, ...]
    missing: tuple[str, ...]
    definitions: tuple[NameUse, ...] = ()

    @property
    def problems(self) -> tuple[str, ...]:
        where = f"program {self.program.program_id}"
        return (*(f"in {where}, {row.name} is used by {row.place}" for row in self.uses),
                *(f"in {where}, {row.name} is defined by {f'the file {row.user}' if row.library_sha256 else row.place}"
                  for row in self.definitions),
                *(f"{where} could not be searched completely: {item}" for item in self.missing))


def search_answers(assumption: ExternalAssumption, contract: ComponentContract,
                   searches: Iterable[ProgramSearch]) -> tuple[SearchAnswer, ...]:
    """One answer for each program of the contract, without the uses in library builds that were inspected."""
    names = {item.name: {row.sha256 for row in item.inspected} for item in assumption.not_used}
    found = {row.program_id: row for row in searches}
    rows = []
    for program in contract.programs:
        search = found.get(program.program_id)
        if search is None or search.main_path != program.main_path:
            rows.append(SearchAnswer(program, (), ("the model job did not search it",)))
            continue
        missing: list[str] = []
        if left := sorted(names.keys() - set(search.names)):
            missing.append(f"the model job did not search it for {', '.join(left)}")
        if names:
            missing += search.missing
        defined = search.definitions
        if left := sorted(set(assumption.not_defined).difference(defined.names if defined else ())):
            missing.append(f"the model job did not search it for definitions of {', '.join(left)}")
        if defined and assumption.not_defined:
            missing += defined.missing
        rows.append(SearchAnswer(
            program,
            tuple(row for row in search.uses
                  if row.name in names and (row.library_sha256 is None or row.library_sha256 not in names[row.name])),
            tuple(dict.fromkeys(missing)),
            tuple(row for row in (defined.found if defined else ()) if row.name in assumption.not_defined)))
    return tuple(rows)


def why_not_met(assumption: ExternalAssumption, contract: ComponentContract,
                searches: Iterable[ProgramSearch]) -> tuple[str, ...]:
    """Why it is not shown that no program of the contract uses or defines the names. Empty when it holds in all."""
    if not contract.programs:
        return ("the contract lists no program, so none could be searched",)
    return tuple(item for row in search_answers(assumption, contract, searches) for item in row.problems)


def search_sha256(assumption: ExternalAssumption, contract: ComponentContract,
                  searches: Iterable[ProgramSearch]) -> str | None:
    """What was found, without line numbers. None when no program was searched."""
    rows = search_answers(assumption, contract, found := tuple(searches))
    def plainly(uses: Iterable[NameUse]) -> list[tuple[str, str, str]]:
        return sorted({(use.name, use.user, use.library_sha256 or "") for use in uses})

    return canonical_json_sha256({"assumption": assumption.content_sha256, "programs": [
        [row.program.program_id, row.program.main_path, sorted(set(row.missing)), plainly(row.uses),
         *([plainly(row.definitions)] if row.definitions else [])]
        for row in rows]}) if rows and found else None
