"""External assumptions and the reviewable component contract."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Document, Fields, optional_field, plain, unique_by
from .expressions import function_names, mentioned_variables, variable_names
from .identity import Dependency, DocumentRef, SnapshotRef, read_dependencies
from .libraries import (
    LIMIT_PREFIX,
    BundledLibrary,
    LibraryLimit,
    LibrarySource,
    LibraryUse,
    UnusedName,
    bundled_library,
    changes_elsewhere,
    keeps_variables,
    limit_assumption_id,
    may_end,
    read_undefined,
    read_unused,
)
from .vocabulary import (
    AssumptionKind,
    AuthorKind,
    DependencyKind,
    FormalRole,
    FunctionRole,
    Guarantor,
)

COMPONENT_CONTRACT_SCHEMA = "appsec-review/lean-component-contract/1"

# These assumptions are about code outside the function, so that code has to be pinned.
_PINS = {
    AssumptionKind.CALLER_OBLIGATION: frozenset({
        DependencyKind.DIRECT_CALLERS, DependencyKind.TRANSITIVE_CALLERS, DependencyKind.PROGRAM}),
    AssumptionKind.CONCURRENCY: frozenset({DependencyKind.PROGRAM}),
    AssumptionKind.DATA_INVARIANT: frozenset({DependencyKind.PROGRAM}),
    AssumptionKind.LIBRARY_BEHAVIOR: frozenset({DependencyKind.LIBRARY}),
}

# Who can answer for each kind. The kind decides what a refutation needs, so it has to fit.
_GUARANTORS = {
    AssumptionKind.CALLER_OBLIGATION: frozenset({Guarantor.CALLER, Guarantor.TOOLCHAIN, Guarantor.DEPLOYMENT}),
    AssumptionKind.CONCURRENCY: frozenset({Guarantor.CALLER, Guarantor.DEPLOYMENT}),
    AssumptionKind.DATA_INVARIANT: frozenset({Guarantor.COMPONENT_OWNER}),
    AssumptionKind.LIBRARY_BEHAVIOR: frozenset({
        Guarantor.LIBRARY, Guarantor.TOOLCHAIN, Guarantor.OPERATING_SYSTEM}),
    AssumptionKind.TOOLCHAIN_BEHAVIOR: frozenset({Guarantor.TOOLCHAIN}),
    AssumptionKind.ENVIRONMENT: frozenset({
        Guarantor.OPERATING_SYSTEM, Guarantor.DEPLOYMENT, Guarantor.TOOLCHAIN, Guarantor.LIBRARY}),
    AssumptionKind.MODEL_ABSTRACTION: frozenset({
        Guarantor.TRANSLATOR, Guarantor.TOOLCHAIN, Guarantor.DEPLOYMENT}),
    AssumptionKind.PROGRAM_CODE: frozenset({Guarantor.COMPONENT_OWNER}),
}

# What a description of outside code can take for granted without saying it in its expression.
_LIMITS = frozenset({AssumptionKind.PROGRAM_CODE, AssumptionKind.ENVIRONMENT})

# What holds for these can differ between two programs that contain the same functions.
_PER_PROGRAM = frozenset({
    AssumptionKind.CALLER_OBLIGATION, AssumptionKind.CONCURRENCY, AssumptionKind.DATA_INVARIANT,
    AssumptionKind.PROGRAM_CODE})

# Assumptions the generator or the statement renderer adds. A contract may name them before they exist.
_GENERATED = ("model", "library", "external", "arguments", "limit")
_OPERATOR = re.compile(r"(?<![A-Za-z0-9_])operator(?![A-Za-z0-9_])")


def split_name(qualified_name: str) -> tuple[str, str]:
    """The scope and the last part of a C++ name, such as ``("net::Ring<a::B>", "~Ring")``."""
    depth, cut = 0, None
    for index, letter in enumerate(qualified_name):
        if depth == 0 and _OPERATOR.match(qualified_name, index):
            break
        if letter in "<(":
            depth += 1
        elif letter in ">)":
            depth -= 1
        elif depth == 0 and qualified_name.startswith("::", index):
            cut = index
    return ("", qualified_name) if cut is None else (qualified_name[:cut], qualified_name[cut + 2:])


def constructed_class(qualified_name: str) -> str | None:
    """The class a constructor or destructor belongs to, or null for any other function."""
    scope, name = split_name(qualified_name)
    plain_name = split_name(scope)[1].split("<", 1)[0]
    return scope if scope and name.split("<", 1)[0].removeprefix("~") == plain_name else None


@dataclass(frozen=True, slots=True)
class FactWording:
    """The same fact about the same object, written with what one function calls it.

    ``session = null`` becomes ``result = null`` for the function that returns the session.

    A function that never receives the object, such as a static member of its class, could still write
    into it. ``object`` then names the object in ``lean_expr``, and what has to be proved is about every
    object there may be. ``apart_by`` names the ``caller_obligation`` that says what such a function
    writes to is not part of the object, in terms of ``object`` and the parameters.
    """

    function_id: str
    lean_expr: str
    object: str | None = None
    apart_by: str | None = None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FactWording:
        read = Fields(raw, where)
        result = cls(read.identifier("function_id"), read.expression("lean_expr"),
                     read.optional("object", read.lean_name), read.optional("apart_by", read.identifier))
        read.done()
        if (result.object is None) != (result.apart_by is None):
            raise ValueError(f"{where} requires object and apart_by together")
        if result.object is not None and "." in result.object:
            raise ValueError(f"{where}.object must be one name")
        return result


@dataclass(frozen=True, slots=True)
class ElsewhereRow:
    """What a call to outside code changes although no argument leads there, for some functions of the contract.

    ``lean_expr`` names the memory with the parameters of the functions in ``function_ids``, as it is when they
    start: ``changes this_ + 40, 4; changes every(i, 128, this_ + 352 * i, 80)``, or ``changes nothing``. It holds
    for every such call below them, not only for those in their own bodies.

    ``runs`` are the functions of the contract through which the outside code gets at that memory, and ``keeps``
    the facts that those functions keep true. If every one of these facts holds just before the call, every one
    holds after it. If one doesn't, nothing at all is known about the call.
    """

    function_ids: tuple[str, ...]
    lean_expr: str
    keeps: tuple[str, ...] = ()
    runs: tuple[str, ...] = ()

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ElsewhereRow:
        read = Fields(raw, where)
        result = cls(
            read.scalars("function_ids", "identifier", minimum=1), read.expression("lean_expr"),
            read.optional("keeps", lambda name: read.scalars(name, "identifier", limit=256)) or (),
            read.optional("runs", lambda name: read.scalars(name, "identifier", limit=64)) or ())
        read.done()
        if bool(result.keeps) != bool(result.runs):
            raise ValueError(f"{where} requires keeps and runs together")
        return result


@dataclass(frozen=True, slots=True)
class FactKeepers:
    """The functions that decide whether a fact about an object holds between calls.

    ``established_by`` make it true whatever the object held before. ``kept_by`` need it on entry
    and leave it true, and functions that only read the object belong here too. After a function in
    ``ended_by`` it is no longer claimed: destructors, and a constructor that leaves the object
    unusable until an establishing function has run. ``classes`` are the qualified names of the
    classes whose members can reach the object, so that a member missing from the lists is noticed.
    A static member function may be missing: it receives no object.
    A fact that no function in the contract establishes stays unproved.

    ``wordings`` has an entry for each function whose parameters do not name the object as the fact's
    own expression does. The independent check has to agree that both say the same.

    ``contracts`` names the other contracts whose functions keep the same fact. Each of them states it
    with the same ID, words, expression and classes, and lists its own functions. It is proved when it
    is proved in all of them. ``starts_by`` names a ``caller_obligation`` for an object that somebody
    outside every contract creates with the fact already true, such as a local variable of a caller.

    ``needs`` names other facts that every function in ``kept_by`` may use on entry too, such as where a
    stored pointer leads. ``facts_needed`` checks that each of them holds whenever this one does. Two facts
    may name each other.
    """

    classes: tuple[str, ...]
    established_by: tuple[str, ...]
    kept_by: tuple[str, ...]
    ended_by: tuple[str, ...]
    wordings: tuple[FactWording, ...] = ()
    contracts: tuple[str, ...] = ()
    starts_by: str | None = None
    needs: tuple[str, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FactKeepers:
        read = Fields(raw, where)
        result = cls(read.scalars("classes", "text", limit=64),
                     read.scalars("established_by", "identifier"),
                     read.scalars("kept_by", "identifier"), read.scalars("ended_by", "identifier"),
                     read.items("wordings", FactWording.from_mapping),
                     read.optional("contracts", lambda name: read.scalars(name, "identifier", limit=64)) or (),
                     read.optional("starts_by", read.identifier),
                     read.optional("needs", lambda name: read.scalars(name, "identifier", limit=64)) or ())
        read.done()
        unknown = sorted(unique_by(result.wordings, lambda row: row.function_id, f"{where}.wordings").keys()
                         - set(result.listed))
        if unknown:
            raise ValueError(f"{where} words the fact for {unknown}, which it does not list")
        if len(set(result.listed)) != len(result.listed):
            raise ValueError(f"{where} lists a function twice")
        return result

    @property
    def listed(self) -> tuple[str, ...]:
        return (*self.established_by, *self.kept_by, *self.ended_by)

    def worded(self, function_id: str) -> FactWording | None:
        return next((row for row in self.wordings if row.function_id == function_id), None)

    def wording(self, function_id: str) -> str | None:
        return row.lean_expr if (row := self.worded(function_id)) is not None else None


@dataclass(frozen=True, slots=True)
class ExternalAssumption:
    """Something the model or proof relies on that its statement does not establish.

    A ``data_invariant`` is a fact that the component's own functions keep true of an object. Those
    functions are named in ``keepers``, so that it can be proved instead of believed. Every other
    kind is about something outside the component, or about how it is called.

    ``describes`` pins the code the statement is about. It is part of what the independent
    check answers for, so a change to that code, or to the callers of a caller obligation, needs a
    new check. No person has reviewed an assumption unless ``origin`` says a person wrote it.

    ``library`` marks one that was copied from a library's shared descriptions.
    ``ends_by_exception`` says that the description leaves out calls which throw, because an exception
    that nothing catches ends the program. That is true only of a program that was compiled so.

    ``limits`` names the assumptions that a description takes for granted without saying so in its
    expression. They count for the decisions that use the description, not for every decision. A
    ``program_code`` assumption says that no program of the contract uses the names in ``not_used`` or
    has its own definition of those in ``not_defined``. Code searches the programs for them, so no agent is
    asked, and it pins no code itself.

    ``elsewhere`` is for calls that change memory to which none of their arguments leads. Descriptions that say
    ``changes elsewhere`` name such an assumption in their ``limits``.
    """

    assumption_id: str
    kind: AssumptionKind
    statement: str
    guarantor: Guarantor
    guarantor_detail: str
    formal_role: FormalRole
    lean_expr: str | None
    origin: AuthorKind
    source_refs: tuple[str, ...]
    describes: tuple[Dependency, ...]
    keepers: FactKeepers | None = None
    library: LibrarySource | None = optional_field(None)
    ends_by_exception: bool = optional_field(False)
    limits: tuple[str, ...] = optional_field(())
    not_used: tuple[UnusedName, ...] = optional_field(())
    not_defined: tuple[str, ...] = optional_field(())
    elsewhere: tuple[ElsewhereRow, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str = "assumption") -> ExternalAssumption:
        read = Fields(raw, where)
        result = cls(
            read.identifier("assumption_id"), read.enum("kind", AssumptionKind),
            read.text("statement"), read.enum("guarantor", Guarantor),
            read.text("guarantor_detail", 500), read.enum("formal_role", FormalRole),
            read.optional("lean_expr", read.expression), read.enum("origin", AuthorKind),
            read.scalars("source_refs", "text", limit=64), read_dependencies(read, "describes"),
            read.optional("keepers", lambda name: FactKeepers.from_mapping(read.take(name), f"{where}.{name}")),
            read.optional("library", lambda name: LibrarySource.from_mapping(read.take(name), f"{where}.{name}")),
            read.optional("ends_by_exception", read.boolean) or False,
            read.optional("limits", lambda name: read.scalars(name, "identifier", limit=64)) or (),
            read.optional("not_used", lambda name: read_unused(read, name)) or (),
            read.optional("not_defined", lambda name: read_undefined(read, name)) or (),
            read.optional("elsewhere", lambda name: read.items(name, ElsewhereRow.from_mapping, minimum=1)) or (),
        )
        read.done()
        if result.guarantor not in _GUARANTORS[result.kind]:
            raise ValueError(f"{where} {result.assumption_id} is a {result.kind.value}, which "
                             f"{result.guarantor.value} cannot guarantee")
        if result.internal != (result.keepers is not None):
            raise ValueError(f"{where} {result.assumption_id} requires keepers exactly when it is a data_invariant")
        if result.internal and result.formal_role is not FormalRole.HYPOTHESIS:
            raise ValueError(f"{where} {result.assumption_id} is a data_invariant, so it needs a formal expression")
        if (result.formal_role is FormalRole.HYPOTHESIS) != (result.lean_expr is not None or bool(result.elsewhere)):
            raise ValueError(f"{where} requires lean_expr or elsewhere exactly when formal_role is hypothesis")
        if result.elsewhere:
            result._check_elsewhere(where)
        if (result.library is not None or result.ends_by_exception) and (
                result.kind is not AssumptionKind.LIBRARY_BEHAVIOR or result.lean_expr is None):
            raise ValueError(f"{where} {result.assumption_id} has library or ends_by_exception, so it must be a "
                             "library_behavior with a formal expression")
        if result.library is None and keeps_variables(result.lean_expr):
            raise ValueError(f"{where} {result.assumption_id} says 'keeps variables', which only the shared description of a "
                             "library can say. Name each variable with 'keeps variable(X)' instead")
        if result.limits and result.kind is not AssumptionKind.LIBRARY_BEHAVIOR:
            raise ValueError(f"{where} {result.assumption_id} has limits, so it must be a library_behavior")
        if result.searched != bool(result.not_used or result.not_defined):
            raise ValueError(f"{where} {result.assumption_id} requires not_used or not_defined exactly when it is a "
                             "program_code")
        if result.searched and (result.formal_role is not FormalRole.AMBIENT or result.describes):
            raise ValueError(f"{where} {result.assumption_id} is a program_code, so it must be ambient and describe "
                             "nothing: every program is searched for it")
        if result.ends_by_exception and not may_end(result.lean_expr):
            raise ValueError(f"{where} {result.assumption_id} has ends_by_exception, so its expression must start with "
                             "returns or ends")
        return result

    def _check_elsewhere(self, where: str) -> None:
        if (self.kind is not AssumptionKind.LIBRARY_BEHAVIOR or self.lean_expr is not None or self.limits
                or self.library is not None):
            raise ValueError(f"{where} {self.assumption_id} has elsewhere, so it must be a library_behavior of its "
                             "own, without lean_expr, limits and library")
        if self.assumption_id.split(":", 1)[0] in _GENERATED:
            raise ValueError(f"{where} {self.assumption_id} has elsewhere, so it can't have the ID of a generated "
                             "assumption")
        twice = sorted(name for name, count in Counter(
            item for row in self.elsewhere for item in row.function_ids).items() if count > 1)
        if twice:
            raise ValueError(f"{where} {self.assumption_id} has more than one row for {twice}")

    def elsewhere_for(self, function_id: str) -> ElsewhereRow | None:
        """What such a call changes below this function, if the assumption says so."""
        return next((row for row in self.elsewhere if function_id in row.function_ids), None)

    @property
    def internal(self) -> bool:
        """Whether the component's own code has to keep this true, so that it can be proved."""
        return self.kind is AssumptionKind.DATA_INVARIANT

    @property
    def searched(self) -> bool:
        """Whether code finds out if this holds, by searching every program of the contract."""
        return self.kind is AssumptionKind.PROGRAM_CODE

    @property
    def differs_by_program(self) -> bool:
        """Whether it can hold in one program and not in another that contains the same functions."""
        return self.kind in _PER_PROGRAM or any(row.kind in (
            DependencyKind.DIRECT_CALLERS, DependencyKind.TRANSITIVE_CALLERS, DependencyKind.PROGRAM)
            for row in self.describes)

    @property
    def pinned(self) -> bool:
        """Whether a change to the code this is about would be noticed.

        An unpinned assumption cannot be checked, and a decision that uses one is never carried over.
        """
        needed = _PINS.get(self.kind)
        return (bool(self.describes) and all(item.sha256 is not None for item in self.describes)
                and (needed is None or any(item.kind in needed for item in self.describes)))

    @property
    def function_names(self) -> tuple[str, ...]:
        """The functions that its formal texts name with ``is_function(...)``."""
        return tuple(dict.fromkeys(name for text in self._texts for name in function_names(text)))

    @property
    def variable_names(self) -> tuple[str, ...]:
        """The variables that its formal texts name with ``in_variable(...)`` or ``keeps variable(...)``."""
        return tuple(dict.fromkeys(name for text in self._texts for name in variable_names(text)))

    @property
    def mentioned_variables(self) -> tuple[str, ...]:
        """Every variable that its formal texts name in any way."""
        texts = (*self._texts, *(row.lean_expr for row in self.elsewhere))
        return tuple(dict.fromkeys(name for text in texts for name in mentioned_variables(text)))

    @property
    def _texts(self) -> Iterator[str]:
        return filter(None, (self.lean_expr, *(row.lean_expr for row in (self.keepers.wordings if self.keepers else ()))))

    @property
    def text_sha256(self) -> str:
        """What the assumption says, independent of the code it was read from."""
        text = {
            "assumption_id": self.assumption_id, "kind": self.kind.value, "statement": self.statement,
            "guarantor": self.guarantor.value, "guarantor_detail": self.guarantor_detail,
            "formal_role": self.formal_role.value, "lean_expr": self.lean_expr, "keepers": plain(self.keepers),
        }
        if self.library is not None:
            text["library"] = plain(self.library)
        if self.ends_by_exception:
            text["ends_by_exception"] = True
        if self.limits:
            text["limits"] = plain(self.limits)
        if self.not_used:
            text["not_used"] = plain(self.not_used)
        if self.not_defined:
            text["not_defined"] = plain(self.not_defined)
        if self.elsewhere:
            text["elsewhere"] = plain(self.elsewhere)
        return canonical_json_sha256(text)

    @property
    def content_sha256(self) -> str:
        """What the check answers for: the text for this exact state of the described code."""
        return canonical_json_sha256({"text": self.text_sha256, "describes": plain(self.describes)})


@dataclass(frozen=True, slots=True)
class Precondition:
    """An entry condition. ``assumption_ids`` names who is accountable for it.

    ``confirms_only`` is a limit that only the order of calls keeps, such as "``begin`` succeeded
    first". Nothing can prove it, so a proof covers the inputs that break it as well. It still limits
    the inputs a counterexample may use.
    """

    precondition_id: str
    statement: str
    lean_expr: str | None
    assumption_ids: tuple[str, ...]
    confirms_only: bool = False

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Precondition:
        read = Fields(raw, where)
        result = cls(read.identifier("precondition_id"), read.text("statement"),
                     read.optional("lean_expr", read.expression),
                     read.scalars("assumption_ids", "identifier", limit=64, minimum=1),
                     read.optional("confirms_only", read.boolean) or False)
        read.done()
        if result.confirms_only and result.lean_expr is None:
            raise ValueError(f"{where} {result.precondition_id} is confirms_only, so it needs a formal expression")
        return result


@dataclass(frozen=True, slots=True)
class ContractFunction:
    """A function in scope. ``unit`` picks one compiled version of a function that has several.

    A function in a header is compiled once for each source file that uses it. Each version has its
    own row, with the same linkage name and place, its own ID and its own preconditions.
    """

    function_id: str
    role: FunctionRole
    qualified_name: str
    linkage_name: str | None
    unit: str | None
    source_path: str
    start_line: int
    end_line: int
    preconditions: tuple[Precondition, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ContractFunction:
        read = Fields(raw, where)
        result = cls(read.identifier("function_id"), read.enum("role", FunctionRole),
                     read.text("qualified_name", 1000), read.optional("linkage_name", read.symbol),
                     read.optional("unit", read.path), read.path("source_path"), read.integer("start_line", 1),
                     read.integer("end_line", 1),
                     read.items("preconditions", Precondition.from_mapping, limit=64))
        read.done()
        if result.end_line < result.start_line:
            raise ValueError(f"{where}.end_line precedes start_line")
        if result.unit is not None and result.linkage_name is None:
            raise ValueError(f"{where}.unit requires linkage_name")
        unique_by(result.preconditions, lambda row: row.precondition_id, f"{where}.preconditions")
        return result

    @property
    def required(self) -> tuple[Precondition, ...]:
        """What a proof may assume."""
        return tuple(row for row in self.preconditions if not row.confirms_only)

    @property
    def limits(self) -> tuple[Precondition, ...]:
        """What only a counterexample has to meet as well."""
        return tuple(row for row in self.preconditions if row.confirms_only)

    @property
    def content_sha256(self) -> str:
        """The function's contract without positions, so unrelated edits do not invalidate it."""
        return canonical_json_sha256({
            "function_id": self.function_id, "role": self.role.value,
            "qualified_name": self.qualified_name, "linkage_name": self.linkage_name,
            "unit": self.unit, "preconditions": plain(self.preconditions),
        })


@dataclass(frozen=True, slots=True)
class OutsideInterface:
    """A way in from outside the source: what sends the input, or what calls a function no code here calls."""

    interface_id: str
    description: str
    calls: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> OutsideInterface:
        read = Fields(raw, where)
        result = cls(read.identifier("interface_id"), read.text("description"), read.scalars("calls", "identifier"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ScopeExclusion:
    subject: str
    reason: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ScopeExclusion:
        read = Fields(raw, where)
        result = cls(read.text("subject", 1000), read.text("reason"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class BuildDifference:
    """One way the program that is deployed differs from the build that was analysed.

    ``assumptions`` are those that hold for the analysed build only. ``model:one-thread`` stands for
    every generated assumption whose ID starts with ``model:one-thread:``. ``source_paths`` are files
    or folders whose code the deployed program replaces. When both are empty, the difference applies
    to every decision.
    """

    difference_id: str
    analysed: str
    deployed: str
    assumptions: tuple[str, ...]
    source_paths: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> BuildDifference:
        read = Fields(raw, where)
        result = cls(read.identifier("difference_id"), read.text("analysed"), read.text("deployed"),
                     read.scalars("assumptions", "identifier"), read.scalars("source_paths", "path"))
        read.done()
        return result

    def affects(self, assumption_ids: Collection[str], source_paths: Collection[str]) -> bool:
        """Whether a decision that rests on these assumptions and files may not hold for the deployed program."""
        return not (self.assumptions or self.source_paths) or any(
            item == name or item.startswith(f"{name}:") for name in self.assumptions for item in assumption_ids
        ) or any(item == name or item.startswith(f"{name}/") for name in self.source_paths for item in source_paths)


@dataclass(frozen=True, slots=True)
class Program:
    """A program built from the target that contains functions of the component. Test programs are left out.

    ``callers_checked`` says that every C and C++ source file of the program is in the analysed build,
    so that nothing in it calls the component unseen. ``main_path`` is the compiled file that gives
    its ``main``, even if the text of ``main`` is in a header.
    ``function_ids`` names the functions whose compiled code is linked into it, whether it calls them
    or not. Null stands for every function of the contract.
    """

    program_id: str
    main_path: str
    callers_checked: bool
    function_ids: tuple[str, ...] | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Program:
        read = Fields(raw, where)
        result = cls(read.identifier("program_id"), read.path("main_path"), read.boolean("callers_checked"),
                     read.optional("function_ids", lambda name: read.scalars(name, "identifier")))
        read.done()
        if result.function_ids == ():
            raise ValueError(f"{where} contains no function of the contract, so it must not be listed")
        return result


def _check_facts(contract_id: str, functions: Mapping[str, ContractFunction],
                 assumptions: Mapping[str, ExternalAssumption]) -> None:
    """Facts about objects name functions of the contract and do not depend on each other in a circle."""
    needs: dict[str, set[str]] = {}
    for name, fact in assumptions.items():
        if fact.keepers is None:
            continue
        unknown = sorted(set(fact.keepers.listed) - functions.keys())
        if unknown:
            raise ValueError(f"contract assumption {name} names {unknown}, which are not functions of this contract. "
                             "When another contract has them, state the fact there as well, list them there, and name "
                             "each contract in the other's keepers.contracts")
        if contract_id in fact.keepers.contracts:
            raise ValueError(f"contract assumption {name} names its own contract in keepers.contracts")
        if wrong := sorted(item for item in fact.keepers.needs
                           if item == name or item not in assumptions or not assumptions[item].internal):
            raise ValueError(f"contract assumption {name} names {wrong} in keepers.needs, which must each be another "
                             "data_invariant of this contract")
        _check_duties(name, fact.keepers, functions, assumptions)
        for item in (*fact.keepers.established_by, *fact.keepers.ended_by):
            owner = constructed_class(functions[item].qualified_name)
            if owner is not None and owner not in fact.keepers.classes:
                raise ValueError(f"contract assumption {name} must list class {owner}, because {item} is its member")
        needs[name] = {item for function_id in fact.keepers.established_by
                       for row in functions[function_id].required for item in row.assumption_ids
                       if assumptions[item].internal}
    while needs:
        ready = {name for name, others in needs.items() if not others & needs.keys()}
        if not ready:
            raise ValueError(f"contract assumptions {sorted(needs)} are each needed to establish the other")
        needs = {name: others for name, others in needs.items() if name not in ready}


def limit_problems(known: Mapping[str, ExternalAssumption]) -> tuple[str, ...]:
    """What a description takes for granted has to be an assumption that somebody or something decides about."""
    problems = [
        f"assumption {name} names the limit {item}, which must be an ambient program_code or environment assumption"
        for name, row in known.items() for item in row.limits
        if item not in known or not known[item].elsewhere and (
            known[item].kind not in _LIMITS or known[item].formal_role is not FormalRole.AMBIENT)]
    problems.extend(_elsewhere_problems(known))
    unnamed = {item for item in known if item.startswith(LIMIT_PREFIX)}.difference(*(row.limits for row in known.values()))
    return (*problems, *(f"assumption {item} is a limit, and no description names it" for item in sorted(unnamed)))


def elsewhere_of(row: ExternalAssumption, known: Mapping[str, ExternalAssumption]) -> ExternalAssumption | None:
    """The assumption that says what a call with this description changes elsewhere, if it changes anything there."""
    return next((known[item] for item in row.limits if item in known and known[item].elsewhere), None)


def _elsewhere_problems(known: Mapping[str, ExternalAssumption]) -> tuple[str, ...]:
    """A description that changes memory elsewhere has to name the one assumption that says where that is."""
    problems: list[str] = []
    for name, row in known.items():
        named = [item for item in row.limits if item in known and known[item].elsewhere]
        if not changes_elsewhere(row.lean_expr):
            problems.extend(f"assumption {name} names {item}, so its expression must say 'changes elsewhere'"
                            for item in named)
        elif row.library is not None:
            problems.append(f"assumption {name} is copied from a library's file, which can't know the functions of a "
                            "contract, so it can't say 'changes elsewhere'")
        elif len(named) != 1:
            problems.append(f"assumption {name} says 'changes elsewhere', so its limits must name exactly one "
                            "assumption that has elsewhere")
    unnamed = {name for name, row in known.items() if row.elsewhere}.difference(*(row.limits for row in known.values()))
    return (*problems, *(f"assumption {name} has elsewhere, and no description names it" for name in sorted(unnamed)))


def _check_elsewhere(functions: Mapping[str, ContractFunction],
                     assumptions: Mapping[str, ExternalAssumption]) -> None:
    """Memory is named with the parameters of functions in scope, and what is said about its contents gets proved."""
    for name, table in assumptions.items():
        for row in table.elsewhere:
            if unknown := sorted({*row.function_ids, *row.runs} - functions.keys()):
                raise ValueError(f"contract assumption {name} names {unknown} in elsewhere, which are not functions of "
                                 "this contract")
            if wrong := sorted(item for item in row.keeps if item not in assumptions or not assumptions[item].internal):
                raise ValueError(f"contract assumption {name} names {wrong} in keeps, which must each be a "
                                 "data_invariant of this contract")
            if unlisted := [(item, run) for item in row.keeps for run in row.runs
                            if (keepers := assumptions[item].keepers) is None
                            or run not in (*keepers.established_by, *keepers.kept_by)]:
                raise ValueError(f"contract assumption {name} says that a call keeps {unlisted[0][0]} because it only runs "
                                 f"{unlisted[0][1]}, which has to be among the functions that keep or establish it")
        if table.elsewhere and any(name in row.assumption_ids for function in functions.values()
                                   for row in function.preconditions):
            raise ValueError(f"contract assumption {name} has elsewhere, so no precondition can name it")


def with_limits(names: Collection[str], known: Mapping[str, ExternalAssumption]) -> frozenset[str]:
    """These assumptions and what the descriptions among them take for granted."""
    return frozenset(names).union(*(known[name].limits for name in names if name in known))


def _check_duties(name: str, keepers: FactKeepers, functions: Mapping[str, ContractFunction],
                  assumptions: Mapping[str, ExternalAssumption]) -> None:
    """What a fact leaves to somebody outside the component is an assumption of its own, so it is judged."""
    wanted = {item for item in (keepers.starts_by, *(row.apart_by for row in keepers.wordings)) if item is not None}
    wrong = sorted(item for item in wanted
                   if item not in assumptions or assumptions[item].kind is not AssumptionKind.CALLER_OBLIGATION)
    if wrong:
        raise ValueError(f"contract assumption {name} names {wrong} in its keepers, which must each be a "
                         "caller_obligation of this contract")
    for item in sorted({row.apart_by for row in keepers.wordings if row.apart_by is not None}):
        if assumptions[item].formal_role is not FormalRole.HYPOTHESIS or any(
                item in row.assumption_ids for function in functions.values() for row in function.preconditions):
            raise ValueError(f"contract assumption {item} says that {name}'s object is left alone, so it needs a formal "
                             "expression, and no precondition can name it")


def _check_precondition(function: ContractFunction, row: Precondition,
                        assumptions: Mapping[str, ExternalAssumption]) -> None:
    where = f"contract precondition {row.precondition_id} of {function.function_id}"
    named = [assumptions[item] for item in row.assumption_ids]
    if row.confirms_only:
        if row.lean_expr is None:
            raise ValueError(f"{where} is confirms_only, so it needs a formal expression to test inputs with")
        if any(item.kind is not AssumptionKind.CALLER_OBLIGATION or item.guarantor is not Guarantor.CALLER
               or item.formal_role is not FormalRole.HYPOTHESIS for item in named):
            raise ValueError(f"{where} is confirms_only, so only the caller can be accountable for it")
        return
    facts = [item for item in named if item.keepers is not None]
    if not facts:
        return
    keepers = facts[0].keepers
    if len(facts) > 1 or (keepers.wording(function.function_id) or facts[0].lean_expr) != row.lean_expr or any(
            item.formal_role is not FormalRole.AMBIENT for item in named if item is not facts[0]):
        raise ValueError(f"{where} must have exactly the expression of the one data_invariant it names, and "
                         "every other assumption it names must be ambient")
    if function.function_id not in keepers.listed:
        raise ValueError(f"{where} needs {facts[0].assumption_id}, so its keepers must list {function.function_id}")


@dataclass(frozen=True, slots=True)
class ComponentContract(Document):
    """The version-controlled scope and assumptions one generated model is built for.

    Everything decided with it is about the build that ``build_profile`` names. ``differences`` says
    where the deployed program is not that build. ``programs`` lists every program of the target's
    default build that contains functions of the component. What callers do can be relied on only in
    programs whose callers were checked, so an empty list means that nothing is known about callers.

    ``libraries`` names the shared descriptions of third-party code that the contract uses, and
    ``bundled`` the copies of such code in the target's repository. Everything else that the target
    compiles from its own repository is the project's code, a stand-in for a library included.
    """

    SCHEMA: ClassVar[str] = COMPONENT_CONTRACT_SCHEMA

    contract_id: str
    title: str
    snapshot: SnapshotRef
    build_profile: str
    functions: tuple[ContractFunction, ...]
    interfaces: tuple[OutsideInterface, ...]
    assumptions: tuple[ExternalAssumption, ...]
    exclusions: tuple[ScopeExclusion, ...]
    differences: tuple[BuildDifference, ...]
    programs: tuple[Program, ...]
    libraries: tuple[LibraryUse, ...] = optional_field(())
    bundled: tuple[BundledLibrary, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ComponentContract:
        read = Fields(raw, "contract")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("contract_id"), read.text("title", 300),
            SnapshotRef.from_mapping(read.take("snapshot"), "contract.snapshot"),
            read.identifier("build_profile"),
            read.items("functions", ContractFunction.from_mapping, minimum=1),
            read.items("interfaces", OutsideInterface.from_mapping),
            read.items("assumptions", ExternalAssumption.from_mapping),
            read.items("exclusions", ScopeExclusion.from_mapping),
            read.items("differences", BuildDifference.from_mapping, limit=64),
            read.items("programs", Program.from_mapping, limit=1024),
            read.optional("libraries", lambda name: read.items(name, LibraryUse.from_mapping, limit=64)) or (),
            read.optional("bundled", lambda name: read.items(name, BundledLibrary.from_mapping, limit=64)) or (),
        )
        read.done()
        functions = unique_by(result.functions, lambda row: row.function_id, "contract.functions")
        assumptions = unique_by(result.assumptions, lambda row: row.assumption_id, "contract.assumptions")
        for name, row in unique_by(result.interfaces, lambda row: row.interface_id, "contract.interfaces").items():
            unknown = sorted(set(row.calls) - functions.keys())
            if unknown or name in functions:
                raise ValueError(f"contract interface {name} " + (
                    f"calls unknown functions {unknown}" if unknown else "has the ID of a function"))
        if not any(row.role is FunctionRole.ENTRY for row in functions.values()):
            raise ValueError("contract requires at least one entry function")
        for function in functions.values():
            for condition in function.preconditions:
                unknown = sorted(set(condition.assumption_ids) - assumptions.keys())
                if unknown:
                    raise ValueError(
                        f"contract precondition {condition.precondition_id} names unknown assumptions {unknown}")
                _check_precondition(function, condition, assumptions)
        for name, program in unique_by(result.programs, lambda row: row.program_id, "contract.programs").items():
            unknown = sorted(set(program.function_ids or ()) - functions.keys())
            if unknown:
                raise ValueError(f"contract program {name} contains unknown functions {unknown}")
        _check_facts(result.contract_id, functions, assumptions)
        _check_elsewhere(functions, assumptions)
        if wrong := limit_problems(assumptions):
            raise ValueError(f"contract {wrong[0]}")
        result._check_uses(assumptions)
        result._check_libraries()
        return result

    def _check_uses(self, assumptions: Mapping[str, ExternalAssumption]) -> None:
        """Limits for counterexamples stay apart from what a proof assumes, and versions can be told apart."""
        both = sorted({item for row in self.functions for limit in row.limits for item in limit.assumption_ids}
                      & {item for row in self.functions for need in row.required for item in need.assumption_ids})
        if both:
            raise ValueError(f"contract assumptions {both} are used by a confirms_only precondition and by another")
        for name, row in unique_by(self.differences, lambda row: row.difference_id, "contract.differences").items():
            unknown = sorted(item for item in row.assumptions
                             if item not in assumptions and item.split(":", 1)[0] not in _GENERATED)
            if unknown:
                raise ValueError(f"contract difference {name} names unknown assumptions {unknown}")
        names = Counter(row.linkage_name for row in self.functions if row.linkage_name is not None)
        unclear = sorted(row.function_id for row in self.functions
                         if row.linkage_name is not None and names[row.linkage_name] > 1 and row.unit is None)
        if unclear:
            raise ValueError(f"contract functions {unclear} have several compiled versions, so each needs its unit")

    def _check_libraries(self) -> None:
        """A copied description says what its library's file said, and third-party code is not decided about."""
        uses = unique_by(self.libraries, lambda row: row.library_id, "contract.libraries")
        for row in self.assumptions:
            if row.library is None:
                continue
            terms = uses[row.library.library_id].terms if row.library.library_id in uses else None
            if terms is None or len(row.source_refs) != 1:
                raise ValueError(f"contract assumption {row.assumption_id} is copied from {row.library.library_id}, so "
                                 "the contract needs that library with its terms, and one source_ref")
            if row.library.sha256 != terms.entry_sha256(
                    row.library.entry_id, row.statement, row.lean_expr or "", row.source_refs[0], row.ends_by_exception,
                    self._limits_of(row.library.library_id, row.limits)):
                raise ValueError(f"contract assumption {row.assumption_id} is not what {row.library.library_id} says")
        for row in self.bundled:
            if other := next((item.path for item in self.bundled if item is not row and (
                    item.path == row.path or row.has_file(item.path))), None):
                raise ValueError(f"contract.bundled lists {row.path} and {other}, which overlap")
        for function in self.functions:
            if found := bundled_library(function.source_path, function.qualified_name, self.bundled):
                raise ValueError(f"contract function {function.function_id} belongs to {found.title}, which is "
                                 "third-party code")

    def _limits_of(self, library_id: str, names: Collection[str]) -> tuple[LibraryLimit, ...]:
        """The limits as the library's file has them."""
        rows = {name: self.assumption(name) for name in names}
        return tuple(LibraryLimit(name.removeprefix(limit_assumption_id(library_id, "")), row.statement,
                                  " ".join(row.source_refs), row.not_used, row.not_defined)
                     for name, row in rows.items() if row is not None)

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.contract_id, self)

    @property
    def always_used(self) -> frozenset[str]:
        """The assumptions that every decision rests on, because nothing says which functions need them.

        Only the limits of a library file are left out, which exist for the descriptions that name them. An assumption
        of the contract itself stays even when a description names it too, because other decisions may need it.
        """
        return frozenset(row.assumption_id for row in self.assumptions
                         if row.formal_role is FormalRole.AMBIENT and not row.assumption_id.startswith(LIMIT_PREFIX))

    def library(self, library_id: str) -> LibraryUse | None:
        return next((row for row in self.libraries if row.library_id == library_id), None)

    def function(self, function_id: str) -> ContractFunction | None:
        return next((row for row in self.functions if row.function_id == function_id), None)

    def callback_names(self, function_id: str) -> tuple[str, ...]:
        """The functions that a pointer can lead to when this function starts, as the contract names them.

        They come from its own preconditions, from the assumptions these rest on, and from the invariants it has
        to keep. What the contract says about outside functions can hand out a pointer anywhere, so every function
        of the contract gets those names.
        """
        item = self.function(function_id)
        if item is None:
            return ()
        used = {name for row in item.preconditions for name in row.assumption_ids}
        return tuple(sorted({
            *(name for row in item.preconditions if row.lean_expr for name in function_names(row.lean_expr)),
            *(name for row in self.assumptions
              if row.assumption_id.startswith("external:") or row.assumption_id in used
              or row.keepers and function_id in row.keepers.listed for name in row.function_names)}))

    @property
    def variable_names(self) -> tuple[str, ...]:
        """Every variable that a condition names with ``in_variable(...)`` or a description with ``keeps variable(...)``."""
        return tuple(sorted({*(name for text in self._entries for name in variable_names(text)),
                             *(name for row in self.assumptions for name in row.variable_names)}))

    @property
    def mentioned_variables(self) -> tuple[str, ...]:
        """Every variable that a formal text of the contract names in any way."""
        return tuple(sorted({*(name for text in self._entries for name in mentioned_variables(text)),
                             *(name for row in self.assumptions for name in row.mentioned_variables)}))

    @property
    def _entries(self) -> Iterator[str]:
        return (row.lean_expr for item in self.functions for row in item.preconditions if row.lean_expr)

    def interface(self, interface_id: str) -> OutsideInterface | None:
        return next((row for row in self.interfaces if row.interface_id == interface_id), None)

    def assumption(self, assumption_id: str) -> ExternalAssumption | None:
        return next((row for row in self.assumptions if row.assumption_id == assumption_id), None)
