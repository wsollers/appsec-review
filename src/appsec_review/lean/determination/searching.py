"""Where the programs of a contract use or define functions and variables that descriptions of outside code rule out.

Some conditions are about a whole program, such as "nothing gives a stream its own buffer" or "the program has no
``operator new`` of its own". No function of the component shows whether they hold, and asking an agent would only
repeat what a search answers.
So the model job searches every program once, and what it found is part of the manifest.

The conditions are about the project's own code. Third-party code is assumed to work as documented, so a library
that gives its own stream a buffer breaks nothing. Such uses are listed with the library instead of counting
against the condition.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Fields, optional_field, plain
from .component import ComponentContract, ExternalAssumption, Program
from .libraries import BundledLibrary, Package, ThirdPartyCode, bundled_library
from .vocabulary import ThirdPartyKind

#: Ways to leave a function for a place further up. Only a jump out of a signal handler can keep a call that has
#: nothing to do with it from going on, so in the project's own code only such a jump counts as a use.
JUMPS = frozenset({"longjmp", "_longjmp", "siglongjmp", "__longjmp_chk"})
#: These change what the project's own calls do, so a use in a library counts like one in the project: they set the
#: function for a failed ``operator new``, add conversions to printf, close every stream, or set the C++ locale.
EVERYWHERE = frozenset({
    "_ZSt15set_new_handlerPFvvE", "register_printf_function", "register_printf_specifier", "register_printf_modifier",
    "register_printf_type", "fcloseall", "_ZNSt6locale6globalERKS_",
})


@dataclass(frozen=True, slots=True)
class NameUse:
    """One use of a name in a program, or one definition of it.

    ``user`` is the function that uses it, or the variable whose first contents do, or the file of a linked
    library. For a definition it is the function or variable itself, or the linked file that has it.
    ``library_sha256`` is there for a library only, and ``package`` for one that a package of the build image owns.
    ``outside_handlers`` is for one of the ``JUMPS`` that no signal handler of the program can reach.
    """

    name: str
    user: str
    source_path: str | None
    line: int | None
    library_sha256: str | None
    package: Package | None = optional_field(None)
    outside_handlers: bool = optional_field(False)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> NameUse:
        read = Fields(raw, where)
        result = cls(read.symbol("name"), read.text("user", 5000), read.optional("source_path", read.path),
                     read.optional("line", lambda name: read.integer(name, 1)),
                     read.optional("library_sha256", read.sha256),
                     read.optional("package", lambda name: Package.from_mapping(read.take(name), f"{where}.{name}")),
                     read.optional("outside_handlers", read.boolean) or False)
        read.done()
        if result.source_path is None and result.line is not None or (
                result.library_sha256 is not None and result.source_path is not None):
            raise ValueError(f"{where} needs source_path for a line, and neither for a library")
        if result.package is not None and result.library_sha256 is None:
            raise ValueError(f"{where} has a package, so it must be a library")
        if result.outside_handlers and (result.library_sha256 is not None or result.name not in JUMPS):
            raise ValueError(f"{where} has outside_handlers, which is only for a jump in the target's code")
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
    """What the search of one program says about one ``program_code`` condition.

    ``uses``, ``missing`` and ``definitions`` speak against it. ``third_party`` are the libraries whose uses don't,
    because they are assumed to work as documented.
    """

    program: Program
    uses: tuple[NameUse, ...]
    missing: tuple[str, ...]
    definitions: tuple[NameUse, ...] = ()
    third_party: tuple[ThirdPartyCode, ...] = ()

    @property
    def problems(self) -> tuple[str, ...]:
        where = f"program {self.program.program_id}"
        return (*(f"in {where}, {row.name} is used by {row.place}{_unowned(row)}" for row in self.uses),
                *(f"in {where}, {row.name} is defined by {f'the file {row.user}' if row.library_sha256 else row.place}"
                  for row in self.definitions),
                *(f"{where} could not be searched completely: {item}" for item in self.missing))


def _unowned(use: NameUse) -> str:
    known = use.library_sha256 is None or use.package is not None or use.name in EVERYWHERE
    return "" if known else ", and no package of the build image owns that file"


def _third_party(use: NameUse, bundled: Iterable[BundledLibrary]) -> ThirdPartyCode | None:
    """The library that a use belongs to, or None if it counts as one in the project's own code."""
    if use.name in EVERYWHERE:
        return None
    if use.library_sha256 is not None:
        return ThirdPartyCode(ThirdPartyKind.LINKED, use.package.name, use.package.version, use.user, use.package.purl,
                              (use.name,)) if use.package else None
    copy = bundled_library(use.source_path, use.user, bundled)
    # The list of changed functions has full names. A variable, or a name that was shortened, can't be found in it.
    if copy is None or copy.changed and (use.line is None or "<" in use.user or use.user.endswith("...")):
        return None
    return ThirdPartyCode(ThirdPartyKind.BUNDLED, copy.name, copy.version, copy.path, None, (use.name,))


def _by_library(rows: Iterable[ThirdPartyCode]) -> tuple[ThirdPartyCode, ...]:
    """One row for each library, with all names."""
    names: dict[ThirdPartyCode, set[str]] = {}
    for row in rows:
        names.setdefault(replace(row, names=()), set()).update(row.names)
    return tuple(replace(row, names=tuple(sorted(names[row])))
                 for row in sorted(names, key=lambda row: (row.kind, row.path, row.name, row.version)))


def third_party_code(assumption: ExternalAssumption, contract: ComponentContract,
                     searches: Iterable[ProgramSearch]) -> tuple[ThirdPartyCode, ...]:
    """The libraries in any program that do what the condition rules out, and are trusted to do it as documented."""
    return _by_library(item for row in search_answers(assumption, contract, searches) for item in row.third_party)


def search_answers(assumption: ExternalAssumption, contract: ComponentContract,
                   searches: Iterable[ProgramSearch]) -> tuple[SearchAnswer, ...]:
    """One answer for each program of the contract.

    It leaves out uses in library builds that were inspected, and jumps that no signal handler can reach.
    """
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
        uses = [(row, _third_party(row, contract.bundled)) for row in search.uses
                if row.name in names and not row.outside_handlers
                and (row.library_sha256 is None or row.library_sha256 not in names[row.name])]
        rows.append(SearchAnswer(
            program, tuple(row for row, library in uses if library is None), tuple(dict.fromkeys(missing)),
            tuple(row for row in (defined.found if defined else ()) if row.name in assumption.not_defined),
            _by_library(library for _, library in uses if library is not None)))
    return tuple(rows)


def why_not_met(assumption: ExternalAssumption, contract: ComponentContract,
                searches: Iterable[ProgramSearch]) -> tuple[str, ...]:
    """Why it is not shown that the project uses or defines none of the names. Empty when it holds in all programs."""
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
         *([plainly(row.definitions)] if row.definitions else []),
         *([{"third_party": plain(row.third_party)}] if row.third_party else [])]
        for row in rows]}) if rows and found else None
