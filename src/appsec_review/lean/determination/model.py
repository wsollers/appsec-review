"""Generated model manifests and per-function evidence that a model matches the native code."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from itertools import pairwise
import re
from typing import Any, ClassVar

from ..contracts import ALLOWED_STANDARD_AXIOMS
from ._fields import MODEL_LIST_LIMIT, Document, Fields, LargeDocument, optional_field, unique_by
from .component import ComponentContract, ExternalAssumption, limit_problems
from .identity import (
    Cost,
    Dependency,
    DocumentRef,
    NamedValue,
    OutsideSource,
    SnapshotRef,
    Tool,
    read_code_place,
    read_cost,
    read_dependencies,
    read_ref,
    read_snapshot,
    read_tool,
    symbol_key,
)
from .expressions import function_names
from .libraries import Package
from .object_access import FactAccess
from .other_builds import OtherBuild
from .outside import ends_program
from .searching import ProgramSearch
from .vocabulary import (
    BoundarySource,
    ContainerCheck,
    CorrespondenceLevel,
    DisagreementKind,
    FunctionModelStatus,
    LimitAccess,
    ModelErrorKind,
    ModelGeneration,
    ModelLimitKind,
    NotModeledReason,
    RepresentationKind,
    ReturnKind,
    UncaughtKind,
)

MODEL_MANIFEST_SCHEMA = "appsec-review/lean-model-manifest/1"
FUNCTION_CORRESPONDENCE_SCHEMA = "appsec-review/lean-function-correspondence/1"
DESCRIPTION_TESTS_SCHEMA = "appsec-review/lean-description-tests/1"
MODEL_DISAGREEMENT_SCHEMA = "appsec-review/lean-model-disagreement/1"
NOT_EXAMINED = "nothing has looked at that code"
_HELD_RE = re.compile(r"Held [0-9]+")
#: The longest input that a record keeps. A connection object of DDNet alone needs about 70 KB.
CASE_LIMIT = 4 * 1024 * 1024


def kept_case(line: str) -> str | None:
    """An input as a record keeps it: unchanged, or not at all."""
    return line if len(line) <= CASE_LIMIT and line.isprintable() else None


@dataclass(frozen=True, slots=True)
class TranslationUnit:
    path: str
    arguments: tuple[str, ...]
    representation_sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> TranslationUnit:
        read = Fields(raw, where)
        result = cls(read.path("path"), read.scalars("arguments", "argument", limit=4096, unique=False),
                     read.sha256("representation_sha256"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ModelBuild:
    """``project`` is the folder of the project whose build this is, and ``.`` stands for the top folder."""

    profile: str
    compiler: Tool
    target_triple: str
    units: tuple[TranslationUnit, ...]
    project: str | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ModelBuild:
        read = Fields(raw, where)
        result = cls(read.identifier("profile"), read_tool(read, "compiler"),
                     read.identifier("target_triple"),
                     read.items("units", TranslationUnit.from_mapping, limit=100_000, minimum=1),
                     read.optional("project", lambda name: read.text(name, 512)))
        read.done()
        unique_by(result.units, lambda row: row.path, f"{where}.units")
        return result


@dataclass(frozen=True, slots=True)
class LeanModule:
    module: str
    path: str
    sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LeanModule:
        read = Fields(raw, where)
        result = cls(read.lean_name("module"), read.path("path"), read.sha256("sha256"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ModelParameter:
    name: str
    source_type: str
    lean_type: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ModelParameter:
        read = Fields(raw, where)
        result = cls(read.identifier("name"), read.text("source_type", 5000), read.text("lean_type"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ModelVariable:
    """Storage that exists for the whole run and that a model uses without knowing what it holds.

    ``name`` is the model's own name for it. ``constant`` storage is never written, but another file
    says what is in it. ``declared_const`` is whether C++ calls it ``const``, or None if the build does not
    record that. Such storage is not ``constant`` if the program sets it up while it runs, and then the model
    does not report a later write to it.
    """

    name: str
    qualified_name: str
    source_type: str
    size: int
    constant: bool
    declared_const: bool | None = False

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ModelVariable:
        read = Fields(raw, where)
        result = cls(read.text("name", 5000), read.text("qualified_name", 5000), read.text("source_type", 5000),
                     read.integer("size", 1), read.boolean("constant"), read.optional("declared_const", read.boolean))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class CallPlace:
    """Where a call is written. Both are null when the build has no line for it."""

    source_path: str | None
    line: int | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> CallPlace:
        read = Fields(raw, where)
        result = cls(read.optional("source_path", read.path), read.optional("line", lambda name: read.integer(name, 1)))
        if (result.source_path is None) != (result.line is None):
            raise read.fail("source_path", "and line are given together")
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class UncheckedLimit:
    """A place that may use memory behind the member or element a pointer was made for.

    The model reports an error there only when the access leaves the whole object, so one that ends in
    the next member counts as fine. ``called_from`` is null when the function itself does it.
    Otherwise it is the call in the function that leads to the place.
    """

    source_path: str | None
    line: int | None
    column: int | None
    access: LimitAccess
    called_from: CallPlace | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> UncheckedLimit:
        read = Fields(raw, where)
        result = cls(read.optional("source_path", read.path), read.optional("line", lambda name: read.integer(name, 1)),
                     read.optional("column", lambda name: read.integer(name, 1)), read.enum("access", LimitAccess),
                     read.optional("called_from", lambda name: CallPlace.from_mapping(read.take(name), f"{where}.{name}")))
        if (result.source_path is None) != (result.line is None):
            raise read.fail("source_path", "and line are given together")
        if result.line is None and result.column is not None:
            raise read.fail("column", "requires a line")
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class RegisterMember:
    """A member that can be read on its own, at a byte ``offset`` in its register.

    ``variant`` marks a part of a union. Such a part need not have a value, because another one may be in use.
    """

    name: str
    source_type: str
    offset: int
    size: int
    variant: bool

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> RegisterMember:
        read = Fields(raw, where)
        result = cls(read.text("name", 1000), read.text("source_type", 5000), read.integer("offset", 0),
                     read.integer("size", 1), read.boolean("variant"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class RegisterLayout:
    """The members of a structure that a parameter of the Lean type ``Held size`` receives in a register.

    ``parameter`` is null for the result. Bytes that no member uses have no value.
    """

    parameter: str | None
    size: int
    members: tuple[RegisterMember, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> RegisterLayout:
        read = Fields(raw, where)
        result = cls(read.optional("parameter", read.identifier), read.integer("size", 1),
                     read.items("members", RegisterMember.from_mapping, minimum=1))
        read.done()
        if any(member.offset + member.size > result.size for member in result.members):
            raise read.fail("members", "must lie inside the register")
        if len(set(result.members)) != len(result.members):
            raise read.fail("members", "must not contain duplicates")
        return result


@dataclass(frozen=True, slots=True)
class OwnObject:
    """A parameter that points to an object of a type with ``size`` bytes.

    In ``own_objects``, ``unchecked_limits`` is shorter for it. The model reports the left out accesses if the memory
    ends with that one object. A proof covers this only if the contract says nothing about bytes before the pointer or
    ``size`` and more bytes behind it.
    """

    parameter: str
    size: int

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> OwnObject:
        read = Fields(raw, where)
        result = cls(read.identifier("parameter"), read.integer("size", 1))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ModelFunction:
    """One compiled function and either its Lean definition or the reason there is none.

    ``model_sha256`` covers the generated text of the function, everything it calls and the
    support library, so equal digests mean the same executable semantics. The place fields mean what
    they do in ``FunctionFingerprint``. ``variables`` includes those of everything it calls.

    ``unchecked_limits`` covers the function and everything it calls. It is empty when no such place
    was found, and null when nobody looked. ``own_objects`` has the parameters that it relies on.
    ``unchecked_elements`` has the accesses that start in one element of an array of objects or arrays and may
    run into the next one, except those that ``unchecked_limits`` has already. It relies on the same parameters.
    ``unchecked_use`` has the places that use memory by position, or give it to the library with a length, where
    only a part of the memory may be in use: an array of fixed size, memory that the code allocates, or memory
    behind a pointer that the code reads. Null means for all three lists that nobody looked.
    ``object_sizes`` has the pointer and reference parameters whose type says what they point to, except arrays, also
    those behind an alias, and types without a size. A parameter that is missing is not known.
    ``registers`` has one entry for each parameter or result of the Lean type ``Held n``.

    ``model_text_sha256`` covers only the generated text of the function itself and the support library, not the
    text of what it calls. It is null when nobody recorded it.

    ``uses_stored_pointers`` also covers everything it calls. It is false only when every access goes
    through a parameter, a variable, or memory that the code creates itself. It is true when the code uses
    memory, or may do so, through a pointer that it reads from memory, makes from a number, or gets from
    outside the model. Releasing memory does not count. It is null when nobody looked.
    """

    function_id: str
    linkage_name: str
    unit: str | None
    qualified_name: str
    source_path: str | None
    start_line: int | None
    end_line: int | None
    compiler_generated: bool
    outside: OutsideSource | None
    status: FunctionModelStatus
    model_symbol: str | None
    model_sha256: str | None
    parameters: tuple[ModelParameter, ...]
    result_type: str | None
    variables: tuple[ModelVariable, ...]
    callees: tuple[str, ...]
    assumption_ids: tuple[str, ...]
    possible_errors: tuple[ModelErrorKind, ...]
    not_modeled_reason: NotModeledReason | None
    not_modeled_detail: str | None
    depends_on: tuple[Dependency, ...]
    unchecked_limits: tuple[UncheckedLimit, ...] | None = optional_field(None)
    registers: tuple[RegisterLayout, ...] = optional_field(())
    uses_stored_pointers: bool | None = optional_field(None)
    own_objects: tuple[OwnObject, ...] = optional_field(())
    unchecked_elements: tuple[UncheckedLimit, ...] | None = optional_field(None)
    unchecked_use: tuple[UncheckedLimit, ...] | None = optional_field(None)
    model_text_sha256: str | None = optional_field(None)
    object_sizes: tuple[OwnObject, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ModelFunction:
        read = Fields(raw, where)
        result = cls(
            read.identifier("function_id"), read.symbol("linkage_name"), read.optional("unit", read.path),
            read.text("qualified_name", 5000), *read_code_place(read),
            read.enum("status", FunctionModelStatus),
            read.optional("model_symbol", read.lean_name), read.optional("model_sha256", read.sha256),
            read.items("parameters", ModelParameter.from_mapping, limit=256),
            read.optional("result_type", read.text), read.items("variables", ModelVariable.from_mapping),
            read.scalars("callees", "identifier", limit=MODEL_LIST_LIMIT),
            read.scalars("assumption_ids", "identifier", limit=MODEL_LIST_LIMIT), read.enums("possible_errors", ModelErrorKind),
            read.optional("not_modeled_reason", lambda name: read.enum(name, NotModeledReason)),
            read.optional("not_modeled_detail", read.text), read_dependencies(read, "depends_on", 1),
            read.optional("unchecked_limits", lambda name: read.items(name, UncheckedLimit.from_mapping, limit=10_000)),
            read.optional("registers", lambda name: read.items(name, RegisterLayout.from_mapping, minimum=1)) or (),
            read.optional("uses_stored_pointers", read.boolean),
            read.optional("own_objects", lambda name: read.items(name, OwnObject.from_mapping, minimum=1)) or (),
            read.optional("unchecked_elements", lambda name: read.items(name, UncheckedLimit.from_mapping, limit=10_000)),
            read.optional("unchecked_use", lambda name: read.items(name, UncheckedLimit.from_mapping, limit=10_000)),
            read.optional("model_text_sha256", read.sha256),
            read.optional("object_sizes", lambda name: read.items(name, OwnObject.from_mapping, minimum=1)) or (),
        )
        read.done()
        types = {**{item.name: item.lean_type for item in result.parameters}, None: result.result_type}
        expected = [(name, kind) for name, kind in types.items() if kind is not None and _HELD_RE.fullmatch(kind)]
        if sorted(expected, key=str) != sorted(((row.parameter, f"Held {row.size}") for row in result.registers), key=str):
            raise read.fail("registers", "must describe each parameter and result of type Held once, and nothing else")
        unique_by(result.variables, lambda row: row.name, f"{where}.variables")
        for name, places in (("unchecked_limits", result.unchecked_limits), ("unchecked_elements", result.unchecked_elements),
                             ("unchecked_use", result.unchecked_use)):
            if places is not None and not result.modeled:
                raise read.fail(name, "requires a model")
            if places is not None and len(set(places)) != len(places):
                raise read.fail(name, "must not contain duplicates")
        if result.unchecked_elements is not None and result.unchecked_limits is None:
            raise read.fail("unchecked_elements", "requires unchecked_limits")
        if set(result.unchecked_elements or ()) & set(result.unchecked_limits or ()):
            raise read.fail("unchecked_elements", "must not repeat unchecked_limits")
        if result.uses_stored_pointers is not None and not result.modeled:
            raise read.fail("uses_stored_pointers", "requires a model")
        if result.model_text_sha256 is not None and not result.modeled:
            raise read.fail("model_text_sha256", "requires a model")
        if result.own_objects and result.unchecked_limits is None:
            raise read.fail("own_objects", "requires unchecked_limits")
        if result.object_sizes and not result.modeled:
            raise read.fail("object_sizes", "requires a model")
        for name, objects in (("own_objects", result.own_objects), ("object_sizes", result.object_sizes)):
            unique_by(objects, lambda row: row.parameter, f"{where}.{name}")
            if not {row.parameter for row in objects} <= {item.name for item in result.parameters}:
                raise read.fail(name, "must name parameters of the model")
        model = (result.model_symbol, result.model_sha256, result.result_type)
        reason = (result.not_modeled_reason, result.not_modeled_detail)
        if result.modeled and (None in model or any(item is not None for item in reason)):
            raise ValueError(f"{where} is modeled and requires a symbol, digest and result type, and no reason")
        if not result.modeled and (None in reason or any(item is not None for item in model)):
            raise ValueError(f"{where} is not modeled and requires a reason and detail, and no model")
        return result

    @property
    def in_target(self) -> bool:
        return self.outside is None

    @property
    def modeled(self) -> bool:
        return self.status is FunctionModelStatus.MODELED

    @property
    def key(self) -> str:
        return symbol_key(self.linkage_name, self.unit)


@dataclass(frozen=True, slots=True)
class CompiledBody:
    """One compiled version of a function: its key in the inventory, and the file it was written in.

    ``outside`` is null when the file is part of the target, whoever wrote it. ``source_path`` is
    null only when the compiler made the function up and names no file.
    """

    key: str
    source_path: str | None
    outside: OutsideSource | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> CompiledBody:
        read = Fields(raw, where)
        result = cls(*_place(read, where))
        read.done()
        return result


def _place(read: Fields, where: str) -> tuple[str, str | None, OutsideSource | None]:
    key, path = read.text("key", 5000), read.optional("source_path", read.path)
    outside = read.optional("outside", lambda name: OutsideSource.from_mapping(read.take(name), f"{where}.{name}"))
    if path is None and outside is not None:
        raise read.fail("source_path", "is required with outside")
    return key, path, outside


@dataclass(frozen=True, slots=True)
class ReturnReason:
    """One way through compiled code that is not known to end the program."""

    kind: ReturnKind
    detail: str
    source_path: str | None
    line: int | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ReturnReason:
        read = Fields(raw, where)
        result = cls(read.enum("kind", ReturnKind), read.text("detail", 2000),
                     read.optional("source_path", read.path), read.optional("line", lambda name: read.integer(name, 1)))
        read.done()
        return result

    @property
    def can_return(self) -> bool:
        return self.kind in (ReturnKind.RETURNS, ReturnKind.RUNS_OFF_END)


@dataclass(frozen=True, slots=True)
class ExceptionExit:
    """A call through which an exception could leave a function."""

    callee: str
    source_path: str | None
    line: int | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ExceptionExit:
        read = Fields(raw, where)
        result = cls(read.text("callee", 2000), read.optional("source_path", read.path),
                     read.optional("line", lambda name: read.integer(name, 1)))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class BoundaryBody(CompiledBody):
    """A compiled version that an assumption replaces, and what its code shows about leaving it.

    ``never_returns`` is true only if every way through the code ends the program. Otherwise
    ``reasons`` has each way that is not known to. ``exceptions`` are the calls through which an
    exception could leave. That there are none does not prove that it cannot throw.
    """

    never_returns: bool
    reasons: tuple[ReturnReason, ...]
    exceptions: tuple[ExceptionExit, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> BoundaryBody:
        read = Fields(raw, where)
        result = cls(*_place(read, where), read.boolean("never_returns"),
                     read.items("reasons", ReturnReason.from_mapping, limit=10_000),
                     read.items("exceptions", ExceptionExit.from_mapping, limit=10_000))
        if result.never_returns == bool(result.reasons):
            raise read.fail("reasons", "has to say why the function may return, and only then")
        read.done()
        return result

    @property
    def can_return(self) -> bool:
        return any(row.can_return for row in self.reasons)


@dataclass(frozen=True, slots=True)
class BoundaryFunction:
    """A function the build compiles and the models leave to an assumption.

    ``assumption_ids`` are all assumptions about what it does, in the contract or generated. There are
    none only when the setting names a function that no model calls. ``bodies`` shows whose code they
    replace. ``said_to_end`` are those of the assumptions that include that it never returns, because
    the code declares it so or the models stop at its calls. ``contradicted`` says that a compiled
    version can return all the same. No refutation may rest on them unless ``never_returns`` is true. ``unit`` is set only for a
    function that is not exported: only code of that unit can call it, and nothing can take its place when
    the native code is linked. ``changed_variables`` are the variables of the models and the
    ``named_variables`` that the compiled versions can write, themselves or through what they call, without the
    constant ones. Any other of them keeps its contents. They are None if the code does not show that, and
    ``changed_reason`` then says why.
    """

    symbol: str
    unit: str | None
    source: BoundarySource
    assumption_ids: tuple[str, ...]
    bodies: tuple[BoundaryBody, ...]
    never_returns: bool
    said_to_end: tuple[str, ...]
    contradicted: bool
    changed_variables: tuple[str, ...] | None
    changed_reason: str | None

    @classmethod
    def of(cls, symbol: str, source: BoundarySource, assumption_ids: tuple[str, ...],
           bodies: tuple[BoundaryBody, ...], said_to_end: tuple[str, ...] = (), unit: str | None = None,
           changed: tuple[str, ...] | None = None, reason: str | None = NOT_EXAMINED) -> BoundaryFunction:
        """With the answers that follow from the compiled versions."""
        return cls(symbol, unit, source, assumption_ids, bodies, bool(bodies) and all(row.never_returns for row in bodies),
                   said_to_end, bool(said_to_end) and any(row.can_return for row in bodies), changed,
                   reason if changed is None else None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> BoundaryFunction:
        read = Fields(raw, where)
        result = cls(read.symbol("symbol"), read.optional("unit", read.path), read.enum("source", BoundarySource),
                     read.scalars("assumption_ids", "identifier"),
                     read.items("bodies", BoundaryBody.from_mapping, minimum=1), read.boolean("never_returns"),
                     read.scalars("said_to_end", "identifier"), read.boolean("contradicted"),
                     read.optional("changed_variables", lambda name: read.items(
                         name, lambda item, where: Fields({"value": item}, where).text("value", 5000), limit=1024)),
                     read.optional("changed_reason", lambda name: read.text(name, 5000)))
        read.done()
        if (result.changed_variables is None) == (result.changed_reason is None):
            raise read.fail("changed_reason", "is given exactly if changed_variables is null")
        unique_by(result.bodies, lambda row: row.key, f"{where}.bodies")
        if not set(result.said_to_end) <= set(result.assumption_ids):
            raise read.fail("said_to_end", "names an assumption that is not one of assumption_ids")
        if result != cls.of(result.symbol, result.source, result.assumption_ids, result.bodies, result.said_to_end,
                            result.unit, result.changed_variables, result.changed_reason):
            raise read.fail("never_returns", "or contradicted does not follow from the bodies")
        return result

    @property
    def key(self) -> str:
        """The name that the models and the assumptions use."""
        return symbol_key(self.symbol, self.unit)

    @property
    def in_target(self) -> bool:
        """Whether the assumption replaces code of the target itself."""
        return any(body.outside is None for body in self.bodies)

    @property
    def doubt(self) -> str | None:
        """What speaks against the assumptions that say this function never returns, or None."""
        if not self.said_to_end or self.never_returns:
            return None
        said = f"{', '.join(self.said_to_end)} {'says' if len(self.said_to_end) == 1 else 'say'}"
        start = (f"Contradiction: {said} that {self.key} never returns, but its compiled code can return."
                 if self.contradicted else f"Nothing confirms that {self.key} ends the program, as {said}.")
        found = [(reason, body.source_path) for body in self.bodies for reason in body.reasons
                 if reason.can_return or not self.contradicted]
        places = [f"{reason.source_path or path}:{reason.line}" if reason.line else reason.source_path or path
                  for reason, path in found]
        text = [reason.detail + (f" ({place})" if place else "")
                for (reason, _), place in zip(found, places, strict=True)]
        more = [f"And {len(text) - 5} more reasons."] * (len(text) > 5)
        return " ".join([start, *text[:5], *more])


@dataclass(frozen=True, slots=True)
class LinkedLibrary:
    """The library file in the build image that has these outside functions.

    The code is compiled but not linked, so this is what a build in that image would link. The libraries that the
    compiler links into every program come first. A function that none of them exports is in the one other file
    that has it, or in no row if there are several. ``package`` owns the file, or is null when none is found.
    """

    file: str
    sha256: str
    package: Package | None
    symbols: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LinkedLibrary:
        read = Fields(raw, where)
        result = cls(
            read.text("file", 512), read.sha256("sha256"),
            read.optional("package", lambda name: Package.from_mapping(read.take(name), f"{where}.{name}")),
            read.scalars("symbols", "symbol", limit=65536, minimum=1))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class NamedFunction:
    """A function that a condition of the contract names with ``is_function(p, "name")``.

    ``name`` is how the models call its address: its linkage name, followed by ``@`` and its unit if only that
    unit can call it. ``keys`` are its rows in the inventory. There are none if the build only declares it.
    """

    name: str
    keys: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> NamedFunction:
        read = Fields(raw, where)
        result = cls(read.text("name", 5000), read.keys("keys"))
        read.done()
        if function_names(f'"{result.name}"') != (result.name,):
            raise ValueError(f"{where}.name must have no spaces, quotation marks or backslashes")
        return result


@dataclass(frozen=True, slots=True)
class UncaughtReason:
    """One thing above a function that could keep an exception from ending the program at once."""

    kind: UncaughtKind
    detail: str
    source_path: str | None
    line: int | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> UncaughtReason:
        read = Fields(raw, where)
        result = cls(read.enum("kind", UncaughtKind), read.text("detail", 2000),
                     read.optional("source_path", read.path), read.optional("line", lambda name: read.integer(name, 1)))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class UncaughtException:
    """Whether an exception that leaves one function ends a program before any other code runs.

    The function is one of the manifest, or one that ``assumption_ids`` describe instead of a model. For
    the latter only the calls in functions of the manifest count. ``reasons`` has the nearest things that
    speak against it, and is not always complete. Whether the function throws at all is not said here.
    """

    function_id: str | None
    assumption_ids: tuple[str, ...]
    ends_at_once: bool
    reasons: tuple[UncaughtReason, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> UncaughtException:
        read = Fields(raw, where)
        result = cls(read.optional("function_id", read.identifier), read.scalars("assumption_ids", "identifier"),
                     read.boolean("ends_at_once"), read.items("reasons", UncaughtReason.from_mapping))
        read.done()
        if (result.function_id is None) != bool(result.assumption_ids):
            raise read.fail("function_id", "or assumption_ids has to name the function, and not both")
        if result.ends_at_once == bool(result.reasons):
            raise read.fail("reasons", "has to say why the program may go on, and only then")
        return result


@dataclass(frozen=True, slots=True)
class ProgramExceptions:
    """What happens in one program of the contract to exceptions that nothing in the component handles."""

    program_id: str
    main_path: str
    functions: tuple[UncaughtException, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ProgramExceptions:
        read = Fields(raw, where)
        result = cls(read.identifier("program_id"), read.path("main_path"),
                     read.items("functions", UncaughtException.from_mapping, limit=100_000))
        read.done()
        unique_by(tuple(item for row in result.functions for item in (row.function_id, *row.assumption_ids) if item),
                  str, f"{where}.functions")
        return result

    def of(self, name: str) -> UncaughtException | None:
        """The answer for a function of the manifest or for an assumption, by its ID."""
        return next((row for row in self.functions if name == row.function_id or name in row.assumption_ids), None)


@dataclass(frozen=True, slots=True)
class StartWriter:
    """A function that writes a variable before ``main``, by its key in the inventory.

    ``by_loader`` says that the program loader starts it itself. ``called_by`` are the functions that can run
    before ``main`` and that call it or take its address, as in the inventory.
    """

    key: str
    by_loader: bool
    called_by: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> StartWriter:
        read = Fields(raw, where)
        result = cls(read.text("key", 5000), read.boolean("by_loader"), _names(read, "called_by"))
        read.done()
        return result


def _names(read: Fields, name: str) -> tuple[str, ...]:
    found = read.items(name, lambda item, where: Fields({"value": item}, where).text("value", 5000), limit=100_000)
    unique_by(found, str, f"{read.where}.{name}")
    return found


@dataclass(frozen=True, slots=True)
class VariableStart:
    """What a variable holds before any code of the program runs. ``name`` is the one in ``ModelFunction.variables``.

    ``lean_name`` is a ``Block`` in ``module``, which is not one of the modules of the manifest because no model needs it.
    Both are null if the contents are not known, and ``reason`` then says why. No model may assume them: a function can run
    at any time. ``refers_to`` are the variables whose address is in the contents. ``written_before_main`` are the functions
    that write the variable by its name before ``main``, or that pass its address to a library function that does. A
    function can be among them that does not run then. They are None if other code could write it too, and
    ``writers_reason`` then says why.
    """

    name: str
    module: LeanModule | None
    lean_name: str | None
    reason: str | None
    refers_to: tuple[str, ...]
    written_before_main: tuple[StartWriter, ...] | None
    writers_reason: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> VariableStart:
        read = Fields(raw, where)
        result = cls(
            read.text("name", 5000),
            read.optional("module", lambda name: LeanModule.from_mapping(read.take(name), f"{where}.{name}")),
            read.optional("lean_name", read.lean_name), read.optional("reason", lambda name: read.text(name, 5000)),
            _names(read, "refers_to"),
            read.optional("written_before_main", lambda name: read.items(name, StartWriter.from_mapping, limit=100_000)),
            read.optional("writers_reason", lambda name: read.text(name, 5000)))
        read.done()
        unknown = result.reason is not None
        if (result.module is None) != unknown or (result.lean_name is None) != unknown:
            raise read.fail("reason", "is given exactly if module and lean_name are null")
        if (result.written_before_main is None) == (result.writers_reason is None):
            raise read.fail("writers_reason", "is given exactly if written_before_main is null")
        unique_by(result.written_before_main or (), lambda row: row.key, f"{where}.written_before_main")
        return result


@dataclass(frozen=True, slots=True)
class ModelManifest(LargeDocument):
    """What one translator run produced for one contract, snapshot and build.

    ``linked_libraries`` come from the build image. The library of a function that is in none is unknown.
    ``uncaught_exceptions`` has a row for each program of the contract. ``variable_starts`` has one for each
    variable of a model that is not constant, and for those that the contents of another row lead to.
    ``named_functions`` are the only functions whose address a condition or statement may name.
    ``named_variables`` are variables that the contract names although no model has to use them. None is constant. A
    condition about a function can name these and the variables of the function's own model, and in ``in_variable``
    only these.
    ``searches`` has a row for each program when some condition of the contract is about names that no
    program uses. ``other_builds`` has a row for each function that another project of the target compiles from
    a file of these functions. It is empty if there is none, and None if nothing looked for other projects.
    ``fact_access`` has the row of ``lean_object_access`` for each fact of the contract about an object, with
    every function that can change the object. It is None if nobody looked.
    ``container_checks`` are the wrong uses of standard containers that these models report. A model without a check
    can let such a use pass, because the memory that it reads is there.
    """

    SCHEMA: ClassVar[str] = MODEL_MANIFEST_SCHEMA

    manifest_id: str
    snapshot: SnapshotRef
    contract: DocumentRef
    inventory: DocumentRef
    generation: ModelGeneration
    representation: RepresentationKind
    build: ModelBuild
    translator: Tool
    support_library: Tool
    lean_toolchain: Tool
    modules: tuple[LeanModule, ...]
    functions: tuple[ModelFunction, ...]
    generated_assumptions: tuple[ExternalAssumption, ...]
    cost: Cost
    boundary_functions: tuple[BoundaryFunction, ...] = optional_field(())
    linked_libraries: tuple[LinkedLibrary, ...] = optional_field(())
    uncaught_exceptions: tuple[ProgramExceptions, ...] = optional_field(())
    named_functions: tuple[NamedFunction, ...] = optional_field(())
    variable_starts: tuple[VariableStart, ...] = optional_field(())
    searches: tuple[ProgramSearch, ...] = optional_field(())
    other_builds: tuple[OtherBuild, ...] | None = optional_field(None)
    fact_access: tuple[FactAccess, ...] | None = optional_field(None)
    named_variables: tuple[ModelVariable, ...] = optional_field(())
    container_checks: tuple[ContainerCheck, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ModelManifest:
        read = Fields(raw, "manifest")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("manifest_id"), read_snapshot(read), read_ref(read, "contract"),
            read_ref(read, "inventory"), read.enum("generation", ModelGeneration),
            read.enum("representation", RepresentationKind),
            ModelBuild.from_mapping(read.take("build"), "manifest.build"), read_tool(read, "translator"),
            read_tool(read, "support_library"), read_tool(read, "lean_toolchain"),
            read.items("modules", LeanModule.from_mapping, limit=MODEL_LIST_LIMIT),
            read.items("functions", ModelFunction.from_mapping, limit=100_000, minimum=1),
            read.items("generated_assumptions", ExternalAssumption.from_mapping, limit=MODEL_LIST_LIMIT), read_cost(read),
            read.optional("boundary_functions", lambda name: read.items(name, BoundaryFunction.from_mapping)) or (),
            read.optional("linked_libraries", lambda name: read.items(name, LinkedLibrary.from_mapping)) or (),
            read.optional("uncaught_exceptions", lambda name: read.items(name, ProgramExceptions.from_mapping)) or (),
            read.optional("named_functions", lambda name: read.items(name, NamedFunction.from_mapping)) or (),
            read.optional("variable_starts", lambda name: read.items(name, VariableStart.from_mapping, limit=100_000)) or (),
            read.optional("searches", lambda name: read.items(name, ProgramSearch.from_mapping)) or (),
            read.optional("other_builds", lambda name: read.items(name, OtherBuild.from_mapping, limit=100_000)),
            read.optional("fact_access", lambda name: read.items(name, FactAccess.from_mapping, limit=MODEL_LIST_LIMIT)),
            read.optional("named_variables", lambda name: read.items(name, ModelVariable.from_mapping)) or (),
            read.optional("container_checks", lambda name: read.enums(name, ContainerCheck)) or (),
        )
        read.done()
        unique_by(result.modules, lambda row: row.module, "manifest.modules")
        unique_by(result.functions, lambda row: row.key, "manifest.functions")
        functions = unique_by(result.functions, lambda row: row.function_id, "manifest.functions")
        unique_by(result.generated_assumptions, lambda row: row.assumption_id, "manifest.generated_assumptions")
        unique_by(result.boundary_functions, lambda row: row.key, "manifest.boundary_functions")
        unique_by(result.uncaught_exceptions, lambda row: row.program_id, "manifest.uncaught_exceptions")
        unique_by(result.searches, lambda row: row.program_id, "manifest.searches")
        unique_by(result.linked_libraries, lambda row: row.file, "manifest.linked_libraries")
        unique_by(result.named_functions, lambda row: row.name, "manifest.named_functions")
        unique_by(result.fact_access or (), lambda row: row.assumption_id, "manifest.fact_access")
        unique_by(result.named_variables, lambda row: row.name, "manifest.named_variables")
        if fixed := [row.name for row in result.named_variables if row.constant]:
            raise ValueError(f"manifest.named_variables has {fixed[:5]}, which nothing can change")
        _check_starts(result)
        linked: set[str] = set()
        for library in result.linked_libraries:
            if twice := sorted(linked.intersection(library.symbols)):
                raise ValueError(f"manifest.linked_libraries has {twice[:5]} in more than one file")
            linked.update(library.symbols)
        for row in result.functions:
            for callee in row.callees:
                if callee not in functions:
                    raise ValueError(f"manifest function {row.function_id} calls unlisted {callee}")
                if row.modeled and not functions[callee].modeled:
                    raise ValueError(f"manifest function {row.function_id} is modeled but calls "
                                     f"{callee}, which is not")
        return result

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.manifest_id, self)

    @property
    def function_names(self) -> tuple[str, ...]:
        """The names that ``is_function(...)`` can have."""
        return tuple(row.name for row in self.named_functions)

    @property
    def variable_sizes(self) -> tuple[tuple[str, int], ...]:
        """The variables that ``in_variable(...)`` can name, with their sizes."""
        return tuple((row.name, row.size) for row in self.named_variables)

    @property
    def variables(self) -> tuple[ModelVariable, ...]:
        """Every variable that a model uses or the contract names."""
        used = (row for function in self.functions for row in function.variables)
        return tuple({row.name: row for row in (*used, *self.named_variables)}.values())

    def nameable(self, function: ModelFunction) -> tuple[str, ...]:
        """What ``variable(...)`` can name in a condition on this function, also where its model does not use it."""
        return tuple(dict.fromkeys(row.name for row in (*function.variables, *self.named_variables)))

    def function(self, function_id: str) -> ModelFunction | None:
        return next((row for row in self.functions if row.function_id == function_id), None)

    def closure(self, function_id: str) -> tuple[ModelFunction, ...]:
        """The function and every modeled function it can call, sorted by ID."""
        rows = {row.function_id: row for row in self.functions}
        seen, pending = {function_id}, [function_id]
        while pending:
            for callee in rows[pending.pop()].callees:
                if callee not in seen:
                    seen.add(callee)
                    pending.append(callee)
        return tuple(rows[key] for key in sorted(seen))


def _check_starts(manifest: ModelManifest) -> None:
    starts = unique_by(manifest.variable_starts, lambda row: row.name, "manifest.variable_starts")
    unique_by((*manifest.modules, *(row.module for row in starts.values() if row.module)), lambda row: row.module,
              "manifest.variable_starts")
    if not starts:
        return
    named = {name: f"variable {row.name} refers to" for row in starts.values() for name in row.refers_to}
    named |= {v.name: f"function {row.function_id} uses" for row in manifest.functions for v in row.variables if not v.constant}
    for name, user in named.items():
        if name not in starts:
            raise ValueError(f"manifest.variable_starts has no row for {name}, which {user}")


def assumption_index(contract: ComponentContract, manifest: ModelManifest) -> dict[str, ExternalAssumption]:
    """An assumption the contract restates replaces the generated one with the same ID."""
    return {**{row.assumption_id: row for row in manifest.generated_assumptions},
            **{row.assumption_id: row for row in contract.assumptions}}


def check_manifest(manifest: ModelManifest, contract: ComponentContract) -> tuple[str, ...]:
    """Problems that stop a manifest from standing for a contract."""
    problems = []
    if manifest.contract != contract.ref:
        problems.append("manifest was generated for a different contract")
    if not manifest.snapshot.same_source(contract.snapshot):
        problems.append("manifest and contract name different snapshots")
    if manifest.build.profile != contract.build_profile:
        problems.append("manifest and contract name different build profiles")
    listed = {row.function_id for row in manifest.functions}
    problems.extend(f"contract function {row.function_id} is missing from the manifest"
                    for row in contract.functions if row.function_id not in listed)
    problems.extend(f"contract function {row.function_id} is not target code" for row in manifest.functions
                    if not row.in_target and contract.function(row.function_id) is not None)
    for scoped in contract.functions:
        found = manifest.function(scoped.function_id)
        if found is None or scoped.linkage_name is None:
            continue
        versions = sum(row.in_target and row.linkage_name == scoped.linkage_name for row in manifest.functions)
        if scoped.unit is not None and scoped.unit != found.unit:
            problems.append(f"contract function {scoped.function_id} names the version compiled in {scoped.unit}, "
                            f"and the model is of {found.unit or 'the only one'}")
        elif scoped.unit is None and versions > 1:
            problems.append(f"contract function {scoped.function_id} has {versions} compiled versions, "
                            "so its unit has to be named")
    boundary = {row.key for row in manifest.boundary_functions}
    problems.extend(f"contract function {row.function_id} is left to an assumption instead of a model"
                    for row in contract.functions if row.linkage_name in boundary
                    or (found := manifest.function(row.function_id)) is not None and found.key in boundary)
    unused = {row.assumption_id for row in manifest.generated_assumptions} - {
        item for rows in (manifest.functions, manifest.generated_assumptions) for row in rows
        for item in (row.assumption_ids if isinstance(row, ModelFunction) else row.limits)}
    problems.extend(f"no function names the generated assumption {item}" for item in sorted(unused))
    known = assumption_index(contract, manifest)
    problems.extend(limit_problems(known))
    problems.extend(f"function {row.function_id} uses unknown assumption {item}"
                    for row in manifest.functions for item in row.assumption_ids if item not in known)
    ending = {row.assumption_id for row in manifest.generated_assumptions if ends_program(row.statement)}
    problems.extend(f"boundary function {row.key} does not list that {item} says it ends the program"
                    for row in manifest.boundary_functions
                    for item in row.assumption_ids if item in ending.difference(row.said_to_end))
    problems.extend(f"boundary function {row.key} names unknown assumption {item}"
                    for row in manifest.boundary_functions for item in row.assumption_ids if item not in known)
    programs = {row.program_id: row.main_path for row in contract.programs}
    for program in manifest.uncaught_exceptions:
        if programs.get(program.program_id) != program.main_path:
            problems.append(f"uncaught exceptions are listed for {program.program_id}, which is not a program of the contract")
        problems.extend(f"uncaught exceptions in {program.program_id} name unknown {item}"
                        for row in program.functions for item in (row.function_id, *row.assumption_ids)
                        if item is not None and item not in listed and item not in known)
    problems.extend(f"names were searched in {row.program_id}, which is not a program of the contract"
                    for row in manifest.searches if programs.get(row.program_id) != row.main_path)
    problems.extend(f"the code of project {row.project} at {row.place} was compared with unknown function {item}"
                    for row in manifest.other_builds or () for item in row.function_ids if item not in listed)
    facts = {row.assumption_id for row in contract.assumptions if row.keepers is not None}
    problems.extend(f"the functions that can change an object are listed for fact {row.assumption_id} of "
                    f"{row.contract_id}, which is not a fact of the contract" for row in manifest.fact_access or ()
                    if row.contract_id != contract.contract_id or row.assumption_id not in facts)
    problems.extend(f"the contract names library {row.library_id} without its terms, so its descriptions are missing"
                    for row in contract.libraries if row.terms is None)
    return tuple(problems)


@dataclass(frozen=True, slots=True)
class Coverage:
    metric: str
    covered: int
    total: int
    uncovered: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Coverage:
        read = Fields(raw, where)
        result = cls(read.identifier("metric"), read.integer("covered"), read.integer("total", 1),
                     read.scalars("uncovered", "text", limit=10_000))
        read.done()
        if result.covered > result.total or len(result.uncovered) > result.total - result.covered:
            raise ValueError(f"{where} counts more than its total")
        return result


@dataclass(frozen=True, slots=True)
class InconclusiveCases:
    """Inputs without a verdict: the model reports a fault that the native build cannot show, stops at a
    limit, or gives nothing that could be compared. ``error_kind`` is null in the last case."""

    error_kind: ModelErrorKind | ModelLimitKind | None
    cases: int
    reason: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> InconclusiveCases:
        read = Fields(raw, where)

        def kind(name: str) -> ModelErrorKind | ModelLimitKind:
            known = {row.value: row for row in (*ModelErrorKind, *ModelLimitKind)}
            value = read.text(name)
            if value not in known:
                raise read.fail(name, f"must be one of {list(known)}")
            return known[value]

        result = cls(read.optional("error_kind", kind), read.integer("cases", 1), read.text("reason"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class AgreedErrors:
    """Inputs on which the native sanitizer and the model both report undefined behaviour of this kind."""

    error_kind: ModelErrorKind
    cases: int

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> AgreedErrors:
        read = Fields(raw, where)
        result = cls(read.enum("error_kind", ModelErrorKind), read.integer("cases", 1))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ReplacedCalls:
    """Calls that a stand-in answered while a function was compared, so the called function did not run.

    ``symbol`` is the name that the models use, with the file when the function is not exported.
    ``recorded`` counts answers that the real function had given to the same call. ``chosen`` counts
    answers that were picked because they satisfy the description. Both count agreed inputs only, so a
    function with neither was never part of the evidence.

    ``assumption_id`` is the description of the function. Where several are about it, as when files declare
    it with different types, ``assumption_ids`` has them all instead. ``untried`` has the clauses that chosen
    answers may never have used: the evidence doesn't show what the caller does when the function does that.
    """

    symbol: str
    assumption_id: str | None
    recorded: int
    chosen: int
    assumption_ids: tuple[str, ...] = optional_field(())
    untried: tuple[str, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ReplacedCalls:
        read = Fields(raw, where)
        result = cls(read.text("symbol", 5000), read.optional("assumption_id", read.identifier),
                     read.integer("recorded"), read.integer("chosen"),
                     read.optional("assumption_ids", lambda name: read.scalars(name, "identifier")) or (),
                     read.optional("untried", lambda name: read.scalars(name, "text")) or ())
        read.done()
        if result.assumption_ids and (result.assumption_id is not None or len(result.assumption_ids) < 2):
            raise ValueError(f"{where} has to name one assumption about {result.symbol}, or several")
        if result.chosen and result.assumption_id is None and not result.assumption_ids:
            raise ValueError(f"{where} has chosen answers for {result.symbol}, which no assumption describes")
        if result.untried and not result.chosen:
            raise ValueError(f"{where} has no chosen answers for {result.symbol}, so none left anything untried")
        return result


@dataclass(frozen=True, slots=True)
class Rechecked:
    """What came of running the input of a ``ModelDisagreement`` again, with the digest ``disagreement``.

    Without ``problem`` the model did what the native code does. ``functions`` are then the modeled
    functions that ran for the input, or None if nobody recorded them. ``problem`` says why there is no
    answer, for example because the input no longer fits the parameters.
    """

    disagreement: str
    functions: tuple[str, ...] | None = optional_field(None)
    problem: str | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Rechecked:
        read = Fields(raw, where)
        result = cls(
            read.sha256("disagreement"),
            read.optional("functions", lambda name: read.scalars(name, "identifier", limit=MODEL_LIST_LIMIT, minimum=1)),
            read.optional("problem", read.text))
        read.done()
        if None not in (result.functions, result.problem):
            raise ValueError(f"{where} says which functions ran although there is no answer")
        return result


@dataclass(frozen=True, slots=True)
class ComparedPlaces:
    """Lines of one source file in the code of the compared function, code that the compiler put into it included.

    ``reached`` has the lines that at least one agreed input ran. After an agreed error only the lines up to and
    including that of the error count. ``not_reached`` has the lines with a part that no agreed input ran, so a line
    can be in both. A part that only runs while an exception passes through is never in ``not_reached``.
    """

    source_path: str
    reached: tuple[int, ...]
    not_reached: tuple[int, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ComparedPlaces:
        read = Fields(raw, where)
        result = cls(read.path("source_path"), *(
            read.items(name, lambda item, at: Fields({"line": item}, at).integer("line", 1), limit=MODEL_LIST_LIMIT)
            for name in ("reached", "not_reached")))
        read.done()
        for name in ("reached", "not_reached"):
            lines = getattr(result, name)
            if any(a >= b for a, b in pairwise(lines)):
                raise read.fail(name, "must be sorted, each line once")
        if not result.reached and not result.not_reached:
            raise ValueError(f"{where} has no line of {result.source_path}")
        return result


@dataclass(frozen=True, slots=True)
class WrittenAt:
    """Where the compared function was in the source, and what its lines said. The fields mean what they do in
    ``FunctionFingerprint``."""

    source_path: str
    start_line: int
    end_line: int
    source_text_sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> WrittenAt:
        read = Fields(raw, where)
        result = cls(read.path("source_path"), read.integer("start_line", 1), read.integer("end_line", 1),
                     read.sha256("source_text_sha256"))
        read.done()
        if result.end_line < result.start_line:
            raise read.fail("end_line", "must not precede start_line")
        return result


@dataclass(frozen=True, slots=True)
class TestedEvidence:
    """Native code and executable model run on the same generated inputs.

    ``compared`` counts the inputs with a verdict: agreed or disagreed. ``failed`` counts inputs
    whose comparison broke. Any of those stops a function from being ``tested``.

    ``inconclusive`` inputs were run and not judged. They are never agreement, and ``coverage`` is
    measured on agreed inputs only. They do not stop a function from being ``tested`` as long as more
    inputs were judged than not, because a refutation still has to prove that the model never reports
    a fault or stops at a limit.

    Negative controls are deliberately wrong models that behaved differently on some input. The
    comparison must catch every one. ``unexercised_controls`` behaved the same on every input, and
    ``unjudged_controls`` behaved differently only on inputs without a verdict. Neither says anything
    about the comparison, so they are not counted.

    ``rechecked`` says for each ``ModelDisagreement`` whose input had to run again what came of it. Only
    that shows that a new model has removed it. A new difference is a record of its own and not here.

    ``places`` has the lines of the target that agreed inputs reached or didn't reach, and is None if nobody
    recorded them. ``returned`` counts the agreed inputs on which the function returned: without an error, an
    exception or the end of the program.

    ``written_at`` says which lines the function had then. A record can be kept while the source around the function
    changes, and line numbers in ``coverage`` and ``places`` are those of that time. Lines of the function with the
    same text have only moved. All others are certain only in the snapshot of the record.
    """

    generator: str
    seed: int
    compared: int
    agreed: int
    disagreed: int
    failed: int
    agreed_errors: tuple[AgreedErrors, ...]
    inconclusive: tuple[InconclusiveCases, ...]
    coverage: Coverage
    negative_controls: int
    negative_controls_detected: int
    undetected_controls: tuple[str, ...]
    unexercised_controls: tuple[str, ...]
    transcript_sha256: str
    replaced: tuple[ReplacedCalls, ...] = optional_field(())
    rechecked: tuple[Rechecked, ...] = optional_field(())
    unjudged_controls: tuple[str, ...] = optional_field(())
    places: tuple[ComparedPlaces, ...] | None = optional_field(None)
    returned: int | None = optional_field(None)
    written_at: WrittenAt | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> TestedEvidence:
        read = Fields(raw, where)
        result = cls(
            read.identifier("generator"), *(read.integer(name) for name in (
                "seed", "compared", "agreed", "disagreed", "failed")),
            read.items("agreed_errors", AgreedErrors.from_mapping),
            read.items("inconclusive", InconclusiveCases.from_mapping),
            Coverage.from_mapping(read.take("coverage"), f"{where}.coverage"),
            read.integer("negative_controls"), read.integer("negative_controls_detected"),
            read.scalars("undetected_controls", "text"), read.scalars("unexercised_controls", "text"),
            read.sha256("transcript_sha256"),
            read.optional("replaced", lambda name: read.items(name, ReplacedCalls.from_mapping, limit=MODEL_LIST_LIMIT)) or (),
            read.optional("rechecked", lambda name: read.items(name, Rechecked.from_mapping, limit=MODEL_LIST_LIMIT)) or (),
            read.optional("unjudged_controls", lambda name: read.scalars(name, "text")) or (),
            read.optional("places", lambda name: read.items(name, ComparedPlaces.from_mapping, limit=MODEL_LIST_LIMIT)),
            read.optional("returned", read.integer),
            read.optional("written_at", lambda name: WrittenAt.from_mapping(read.take(name), f"{where}.{name}")),
        )
        read.done()
        unique_by(result.replaced, lambda row: row.symbol, f"{where}.replaced")
        unique_by(result.rechecked, lambda row: row.disagreement, f"{where}.rechecked")
        unique_by(result.places or (), lambda row: row.source_path, f"{where}.places")
        unique_by(result.agreed_errors, lambda row: row.error_kind.value, f"{where}.agreed_errors")
        unique_by(result.inconclusive, lambda row: f"{row.error_kind or 'none'}: {row.reason}",
                  f"{where}.inconclusive")
        if (result.agreed + result.disagreed != result.compared
                or result.error_agreements + (result.returned or 0) > result.agreed
                or result.negative_controls_detected + len(result.undetected_controls) != result.negative_controls):
            raise ValueError(f"{where} has counts that do not add up")
        return result

    @property
    def error_agreements(self) -> int:
        return sum(row.cases for row in self.agreed_errors)

    @property
    def passed(self) -> bool:
        return (self.compared > sum(row.cases for row in self.inconclusive) and self.disagreed == 0
                and self.failed == 0 and self.coverage.covered > 0
                and 0 < self.negative_controls == self.negative_controls_detected)


@dataclass(frozen=True, slots=True)
class Contradiction:
    """A call of the real function that its description allows, with an answer that it rules out.

    ``case`` is the input of ``function_id`` as the native test program reads it, so that a corrected description can
    be tested with it again. It is None if the input was not kept.
    """

    function_id: str
    case: str | None
    call: int
    clause: str
    seen: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Contradiction:
        read = Fields(raw, where)
        result = cls(read.identifier("function_id"), read.optional("case", lambda name: read.text(name, CASE_LIMIT)),
                     read.integer("call"),
                     read.text("clause"), read.text("seen"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class DescriptionBasis:
    """What was tested, in which code, and with what. A later round needs it to tell which description a contradiction counts against.

    ``description_sha256`` covers only what a call can contradict: the function, whatever its type, the Lean text, and
    the table of the memory it changes elsewhere if it has one.
    ``code_sha256`` and ``environment_sha256`` are those of the correspondence record. Null is unknown.
    """

    description_sha256: str
    contract_id: str
    function_id: str
    code_sha256: str | None
    environment_sha256: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> DescriptionBasis:
        read = Fields(raw, where)
        result = cls(read.sha256("description_sha256"), read.identifier("contract_id"), read.identifier("function_id"),
                     read.optional("code_sha256", read.sha256), read.optional("environment_sha256", read.sha256))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class RepeatedInput:
    """An input that broke an earlier text of a description, and that the function had to run again.

    ``problem`` says why its calls don't show whether the text now allows them. If it is None, they were checked.
    ``no_call`` says that the input ran to the end and led to no such call."""

    input_sha256: str
    problem: str | None = None
    no_call: bool = optional_field(False)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> RepeatedInput:
        read = Fields(raw, where)
        result = cls(read.sha256("input_sha256"), read.optional("problem", read.text),
                     read.optional("no_call", read.boolean) or False)
        read.done()
        if result.no_call and result.problem is None:
            raise ValueError(f"{where} needs a problem, because a call that was not made was not checked")
        return result


@dataclass(frozen=True, slots=True)
class DescriptionTests(Document):
    """How the description of a function outside the model held up when the real function was called.

    ``assumption`` is the assumption's ID and ``content_sha256``, so tests that passed say nothing about
    another installed copy. A contradiction counts against the same description everywhere, which
    ``basis`` names. Tests without it were made before it existed and have to be run again. ``checked`` counts the calls that the description covers. They are
    evidence from tests, never a proof. ``not_covered`` counts calls that it says nothing about.
    ``undecided`` counts calls that neither passed nor contradicted it, because they can reach bytes
    whose value the model does not know, such as a library's own.
    ``case`` of a contradiction is its input, or null if that was not kept. ``not_run`` says why the
    real function could not be called, and that never counts as passed. ``unchecked`` has the clauses that
    no call here could contradict, so the calls that passed say nothing about them. None if nobody recorded them.
    ``repeated`` has the inputs that broke an earlier text of the description and had to run again here.
    """

    SCHEMA: ClassVar[str] = DESCRIPTION_TESTS_SCHEMA

    tests_id: str
    snapshot: SnapshotRef
    assumption: DocumentRef
    native_build: NativeBuild | None
    generator: str | None
    seed: int | None
    checked: int
    not_covered: int
    contradictions: tuple[Contradiction, ...]
    not_run: str | None
    transcript_sha256: str | None
    cost: Cost
    undecided: int = optional_field(0)
    basis: DescriptionBasis | None = optional_field(None)
    unchecked: tuple[str, ...] | None = optional_field(None)
    repeated: tuple[RepeatedInput, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> DescriptionTests:
        read = Fields(raw, "tests")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("tests_id"), read_snapshot(read), read_ref(read, "assumption"),
            read.optional("native_build", lambda name: NativeBuild.from_mapping(read.take(name), f"tests.{name}")),
            read.optional("generator", read.identifier), read.optional("seed", read.integer), read.integer("checked"),
            read.integer("not_covered"), read.items("contradictions", Contradiction.from_mapping),
            read.optional("not_run", read.text), read.optional("transcript_sha256", read.sha256), read_cost(read),
            read.optional("undecided", read.integer) or 0,
            read.optional("basis", lambda name: DescriptionBasis.from_mapping(read.take(name), f"tests.{name}")),
            read.optional("unchecked", lambda name: read.scalars(name, "text")),
            read.optional("repeated", lambda name: read.items(
                name, RepeatedInput.from_mapping, limit=MODEL_LIST_LIMIT)) or ())
        read.done()
        unique_by(result.repeated, lambda row: row.input_sha256, "tests.repeated")
        run = (result.native_build, result.generator, result.seed, result.transcript_sha256)
        if any((item is None) != (result.not_run is not None) for item in run):
            raise ValueError("tests require native_build, generator, seed and transcript_sha256 exactly when "
                             "not_run is null")
        if result.not_run is not None and (result.checked or result.not_covered or result.undecided
                                           or result.unchecked is not None
                                           or any(row.problem is None for row in result.repeated)):
            raise ValueError("tests that did not run have no calls")
        if len(result.contradictions) > result.checked:
            raise ValueError("tests have more contradictions than checked calls")
        return result

    @property
    def passed(self) -> bool:
        return self.checked > 0 and not self.contradictions

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.tests_id, self)


@dataclass(frozen=True, slots=True)
class RanFunction:
    """A modeled function that ran for an input, with the digests of its own code and of its model then."""

    function_id: str
    linkage_name: str
    unit: str | None
    body_sha256: str
    model_sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> RanFunction:
        read = Fields(raw, where)
        result = cls(read.identifier("function_id"), read.symbol("linkage_name"), read.optional("unit", read.path),
                     read.sha256("body_sha256"), read.sha256("model_sha256"))
        read.done()
        return result

    @property
    def key(self) -> str:
        return symbol_key(self.linkage_name, self.unit)


@dataclass(frozen=True, slots=True)
class ModelDisagreement(Document):
    """An allowed input on which the compiled code did something that its model does not do.

    A search for a counterexample or a comparison found it. A model is wrong there, or the test around the
    native code is. Either way no proof about the models that ran counts, in any contract that has them.

    ``functions`` starts with the function that was run. If ``traced`` is true, the others are the modeled
    functions that ran for the input. Otherwise nobody recorded them, and they are all that it can reach.
    ``code_sha256`` is the closure digest of the first one, and ``test_sha256`` the test program.

    ``claim`` is the one whose search found it, or null when a comparison did. ``case`` is the input as the
    native test program reads it, or null when it was not kept, and then nobody can run it again. ``seen``
    says what differed.
    """

    SCHEMA: ClassVar[str] = MODEL_DISAGREEMENT_SCHEMA

    disagreement_id: str
    snapshot: SnapshotRef
    kind: DisagreementKind
    contract_id: str
    code_sha256: str
    test_sha256: str
    functions: tuple[RanFunction, ...]
    traced: bool
    claim: DocumentRef | None
    case: str | None
    seen: str
    log_sha256: str | None

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ModelDisagreement:
        read = Fields(raw, "disagreement")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("disagreement_id"), read_snapshot(read), read.enum("kind", DisagreementKind),
            read.identifier("contract_id"), read.sha256("code_sha256"), read.sha256("test_sha256"),
            read.items("functions", RanFunction.from_mapping, limit=MODEL_LIST_LIMIT, minimum=1), read.boolean("traced"),
            read.optional("claim", lambda name: DocumentRef.from_mapping(read.take(name), f"disagreement.{name}")),
            read.optional("case", lambda name: read.text(name, CASE_LIMIT)), read.text("seen", 4000),
            read.optional("log_sha256", read.sha256))
        read.done()
        unique_by(result.functions, lambda row: row.function_id, "disagreement.functions")
        unique_by(result.functions, lambda row: row.key, "disagreement.functions")
        return result

    @property
    def function_id(self) -> str:
        """The function that was run."""
        return self.functions[0].function_id

    @property
    def model_sha256(self) -> str:
        return self.functions[0].model_sha256

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.disagreement_id, self)


@dataclass(frozen=True, slots=True)
class BoundedEvidence:
    """``equivalent`` is null when the check ended without a verdict."""

    tool: Tool
    bounds: tuple[NamedValue, ...]
    complete_within_bounds: bool
    equivalent: bool | None
    log_sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> BoundedEvidence:
        read = Fields(raw, where)
        result = cls(read_tool(read, "tool"), read.items("bounds", NamedValue.from_mapping, limit=64, minimum=1),
                     read.boolean("complete_within_bounds"),
                     read.optional("equivalent", read.boolean), read.sha256("log_sha256"))
        read.done()
        return result

    @property
    def passed(self) -> bool:
        return self.complete_within_bounds and self.equivalent is True


@dataclass(frozen=True, slots=True)
class ProvenEvidence:
    theorem: str
    axioms: tuple[str, ...]
    checker: Tool
    log_sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ProvenEvidence:
        read = Fields(raw, where)
        result = cls(read.lean_name("theorem"), read.scalars("axioms", "lean_name"),
                     read_tool(read, "checker"), read.sha256("log_sha256"))
        read.done()
        return result

    @property
    def passed(self) -> bool:
        return set(self.axioms) <= ALLOWED_STANDARD_AXIOMS


@dataclass(frozen=True, slots=True)
class NativeBuild:
    compiler: Tool
    arguments: tuple[str, ...]
    image: str
    binary_sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> NativeBuild:
        read = Fields(raw, where)
        result = cls(read_tool(read, "compiler"), read.scalars("arguments", "argument", limit=4096, unique=False),
                     read.text("image", 500), read.sha256("binary_sha256"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class FunctionCorrespondence(Document):
    """The strongest passing evidence that one model function behaves like the native function.

    ``unfinished`` means the comparison did not run to its end, for example because time ran out.
    Such a record is never kept for a later round, although nothing it depends on has changed.
    """

    SCHEMA: ClassVar[str] = FUNCTION_CORRESPONDENCE_SCHEMA

    correspondence_id: str
    snapshot: SnapshotRef
    model: DocumentRef
    function_id: str
    model_sha256: str | None
    level: CorrespondenceLevel
    reason: str | None
    unfinished: bool
    native_build: NativeBuild | None
    tested: TestedEvidence | None
    bounded: BoundedEvidence | None
    proven: ProvenEvidence | None
    depends_on: tuple[Dependency, ...]
    cost: Cost

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> FunctionCorrespondence:
        read = Fields(raw, "correspondence")
        read.schema(cls.SCHEMA)

        def part(name: str, kind: Any) -> Any:
            return read.optional(name, lambda key: kind.from_mapping(read.take(key), f"correspondence.{key}"))

        result = cls(
            read.identifier("correspondence_id"), read_snapshot(read), read_ref(read, "model"),
            read.identifier("function_id"), read.optional("model_sha256", read.sha256),
            read.enum("level", CorrespondenceLevel), read.optional("reason", read.text), read.boolean("unfinished"),
            part("native_build", NativeBuild), part("tested", TestedEvidence), part("bounded", BoundedEvidence),
            part("proven", ProvenEvidence), read_dependencies(read, "depends_on", 1), read_cost(read),
        )
        read.done()
        if (result.level is CorrespondenceLevel.NONE) != (result.reason is not None):
            raise ValueError("correspondence requires a reason exactly when its level is none")
        if result.unfinished and (result.level is not CorrespondenceLevel.NONE
                                  or any((result.tested, result.bounded, result.proven))):
            raise ValueError("an unfinished correspondence has level none and no evidence")
        if result.level is not CorrespondenceLevel.NONE and result.model_sha256 is None:
            raise ValueError("correspondence above none requires model_sha256")
        if result.level is not result.supported_level:
            raise ValueError(f"correspondence level must be {result.supported_level.value} for this evidence")
        if result.tested is not None and result.native_build is None:
            raise ValueError("tested correspondence requires native_build")
        return result

    @property
    def disagrees(self) -> bool:
        """Any recorded disagreement overrides every passing check."""
        return (self.tested is not None and self.tested.disagreed > 0
                or self.bounded is not None and self.bounded.equivalent is False)

    @property
    def supported_level(self) -> CorrespondenceLevel:
        if self.disagrees:
            return CorrespondenceLevel.NONE
        for level, evidence in ((CorrespondenceLevel.PROVEN, self.proven),
                                (CorrespondenceLevel.BOUNDED, self.bounded),
                                (CorrespondenceLevel.TESTED, self.tested)):
            if evidence is not None and evidence.passed:
                return level
        return CorrespondenceLevel.NONE

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.correspondence_id, self)
