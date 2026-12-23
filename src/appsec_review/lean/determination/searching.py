"""Where the programs of a contract use functions and variables that descriptions of outside code rule out.

Some conditions are about a whole program, such as "nothing gives a stream its own buffer". No function
of the component shows whether they hold, and asking an agent would only repeat what a search answers.
So the model job searches every program once, and what it found is part of the manifest.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Fields
from .component import ComponentContract, ExternalAssumption, Program


@dataclass(frozen=True, slots=True)
class NameUse:
    """One use of a name in a program.

    ``user`` is the function that uses it, or the variable whose first contents do, or the file of a linked
    library. ``library_sha256`` is there for a library only.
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
class ProgramSearch:
    """What a search of one program for ``names`` found: in the code that can run, and in what it links.

    ``missing`` says which parts could not be read. While it has an entry, a name without a use may still
    have one.
    """

    program_id: str
    main_path: str
    names: tuple[str, ...]
    uses: tuple[NameUse, ...]
    missing: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ProgramSearch:
        read = Fields(raw, where)
        result = cls(read.identifier("program_id"), read.path("main_path"),
                     read.scalars("names", "symbol", minimum=1),
                     read.items("uses", NameUse.from_mapping, limit=100_000), read.scalars("missing", "text"))
        read.done()
        if other := sorted({row.name for row in result.uses}.difference(result.names)):
            raise read.fail("uses", f"has {other[:5]}, which were not searched for")
        return result


def names_to_search(assumptions: Iterable[ExternalAssumption]) -> tuple[str, ...]:
    """Every name that one of these conditions says nothing uses."""
    return tuple(sorted({item.name for row in assumptions for item in row.not_used}))


@dataclass(frozen=True, slots=True)
class SearchAnswer:
    """What the search of one program says about one ``program_code`` condition."""

    program: Program
    uses: tuple[NameUse, ...]
    missing: tuple[str, ...]

    @property
    def problems(self) -> tuple[str, ...]:
        where = f"program {self.program.program_id}"
        return (*(f"in {where}, {row.name} is used by {row.place}" for row in self.uses),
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
        left = sorted(names.keys() - set(search.names))
        rows.append(SearchAnswer(
            program,
            tuple(row for row in search.uses
                  if row.name in names and (row.library_sha256 is None or row.library_sha256 not in names[row.name])),
            (*((f"the model job did not search it for {', '.join(left)}",) if left else ()), *search.missing)))
    return tuple(rows)


def why_not_met(assumption: ExternalAssumption, contract: ComponentContract,
                searches: Iterable[ProgramSearch]) -> tuple[str, ...]:
    """Why it is not shown that no program of the contract uses the names. Empty when it holds in all of them."""
    if not contract.programs:
        return ("the contract lists no program, so none could be searched",)
    return tuple(item for row in search_answers(assumption, contract, searches) for item in row.problems)


def search_sha256(assumption: ExternalAssumption, contract: ComponentContract,
                  searches: Iterable[ProgramSearch]) -> str | None:
    """What was found, without line numbers. None when no program was searched."""
    rows = search_answers(assumption, contract, found := tuple(searches))
    return canonical_json_sha256({"assumption": assumption.content_sha256, "programs": [
        [row.program.program_id, row.program.main_path, sorted(set(row.missing)),
         sorted({(use.name, use.user, use.library_sha256 or "") for use in row.uses})]
        for row in rows]}) if rows and found else None
