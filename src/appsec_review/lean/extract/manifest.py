"""Describe the models of one component in the shared manifest format.

A manifest covers the functions its contract names and every modeled function they call. Each row
is either a Lean definition or the construct that stopped the translation. The manifest records how
the model was made and what it leaves out. It is no evidence that the model matches the program;
correspondence records hold that.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import posixpath
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import cache, cached_property
from pathlib import Path
from typing import NamedTuple

from appsec_review.lean.determination._fields import LIST_LIMIT, MODEL_LIST_LIMIT
from appsec_review.lean.determination.component import ComponentContract, ContractFunction, ExternalAssumption
from appsec_review.lean.determination.dependencies import model_dependencies
from appsec_review.lean.determination.frame import in_library
from appsec_review.lean.determination.identity import (
    Cost,
    Dependency,
    DocumentRef,
    OutsideSource,
    SnapshotRef,
    Tool,
    symbol_key,
)
from appsec_review.lean.determination.inventory import CallGraph, FunctionFingerprint
from appsec_review.lean.determination.libraries import UnusedName, limit_assumption_id, outside_id, without_type
from appsec_review.lean.determination.model import (
    BoundaryFunction,
    CallPlace,
    CompiledBody,
    LeanModule,
    LinkedLibrary,
    ModelBuild,
    ModelFunction,
    ModelManifest,
    ModelParameter,
    ModelVariable,
    OwnObject,
    ProgramExceptions,
    RegisterLayout,
    RegisterMember,
    TranslationUnit,
    UncheckedLimit,
    VariableStart,
)
from appsec_review.lean.determination.expressions import ExpressionError
from appsec_review.lean.determination.outside import Signature, always_throws, ends_program
from appsec_review.lean.determination.searching import ProgramSearch, WantedNames
from appsec_review.lean.determination.vocabulary import (
    AssumptionKind,
    AuthorKind,
    BoundarySource,
    ContainerCheck,
    DependencyKind,
    FormalRole,
    FunctionModelStatus,
    FunctionRole,
    Guarantor,
    LimitAccess,
    ModelGeneration,
    NotModeledReason,
    RepresentationKind,
    ReturnKind,
)

from . import callbacks, contracts
from .capture import CAPTURE_FLAGS
from .debuginfo import declared_const, parameter_types, source_type, variable_text
from .elements import ElementLimits
from .indirect import Table
from .installed import Installed
from .inventory import Origins, Places, Program, digest, printable, tool
from .leanprint import lean_type
from .library import Key, Library, support_digest
from .limits import Described, Limits, Place
from .names_used import NamesUsed
from .outcomes import clipped, error_kinds, model_errors, plain, refusal_reason, short_name
from .outside_uses import Uses, read_uses
from .pointed_variables import named_variables
from .returning import Returning
from .starts import variable_starts
from .statics import Storage
from .uncaught import Exceptions
from .translate import Reason, Refused, Translated, _Translator, exported
from .writing import Writing

PLACE_LIMIT = 10_000
DETAIL_LIMIT = 2000
ADVICE_LIMIT = 1000


class ManifestError(ValueError):
    """The contract or the build cannot be described by one manifest."""


@dataclass(frozen=True)
class Toolchain:
    """What compiled the code and what will check the models. ``image`` holds the compiler and its headers."""

    compiler: Tool
    lean: Tool
    image: OutsideSource


@dataclass(frozen=True)
class ModelPackage:
    """A manifest, the Lean text of its modules and the source position of each model step.

    ``starts`` are the modules with the start contents of variables, which no model needs.
    ``sites`` maps a function ID to ``(path, line, column)`` for each step number, or None for a
    step the compiler added. Positions are kept apart from the Lean text so that moving a function
    changes neither the model nor its digest.
    """

    manifest: ModelManifest
    modules: dict[str, str]
    starts: dict[str, str]
    sites: dict[str, tuple[tuple[str, int, int] | None, ...]]

    def source_map(self) -> str:
        return json.dumps(self.sites, sort_keys=True, separators=(",", ":")) + "\n"


def function_id(row: FunctionFingerprint) -> str:
    """A stable readable name. It changes only when the linker name or the owning unit does."""
    name = ".".join(re.sub(r"[^A-Za-z0-9_]+", "-", part) for part in row.qualified_name.split("::"))
    return f"{name.strip('._-')[:120].rstrip('._-') or 'function'}:{hashlib.sha256(row.key.encode()).hexdigest()[:10]}"


@cache
def translator_tool() -> Tool:
    """Everything that decides the Lean text of a model. Code that only describes models is left out."""
    here = Path(__file__).resolve().parent
    names = (
        *("atomics", "capture", "contracts", "exceptions", "floats", "formats", "held", "indirect", "leanprint"),
        "library",
        *("linking", "llir", "mir", "recursion", "ssa", "statics", "translate"),
    )
    return tool("lean-extract", "3", [here / f"{name}.py" for name in names])


@cache
def _member_rule() -> Dependency:
    """The code that decides how far a pointer to a member may reach, so other edits don't reopen the question."""
    parts = (_Translator.gep, _Translator.accessed, _Translator.member_limit, _Translator.own_pointer, _Translator.limit,
             _Translator.offsets)
    names = "elements", "limits", "loops", "outside_uses", "pointees", "pointers"
    files = (Path(__file__).with_name(f"{name}.py").read_text("utf-8") for name in names)
    text = digest(*map(inspect.getsource, parts), *files)
    return Dependency(DependencyKind.TRANSLATOR, "lean-extract/member-bounds", text)


def support_tool() -> Tool:
    return Tool("CxxModel", "1", support_digest())


def model_digest(library: Library, key: Key, support_sha256: str) -> str:
    """The digest of a model: the text of its module, of every module it calls and of the support library.

    The text does not name the members of a structure in a register, so these are added where there are any.
    """
    layout = str(library.project.registers(*key))
    return digest(support_sha256, *(x for item in sorted(library.texts(key).items()) for x in item), *([layout] if layout else []))


def own_text_digest(library: Library, key: Key, support_sha256: str) -> str:
    """The same without the text of what the function calls, so it stays when only that changes.

    A call cycle is printed into the module of one of its functions, so each of them has the text of all.
    """
    rows = [library.entry(key), *map(library.module, library.cycle(key) or (key,))]
    modules = {row.name: row.text for row in rows}
    layout = str(library.project.registers(*key))
    return digest(support_sha256, *(x for item in sorted(modules.items()) for x in item), layout)


def contract_function(row: FunctionFingerprint, role: FunctionRole) -> ContractFunction:
    """The contract entry for a compiled target function, under the ID a manifest gives it."""
    if row.outside is not None or row.source_path is None or row.start_line is None or row.end_line is None:
        raise ManifestError(f"{row.key} is not written in the target")
    return ContractFunction(
        function_id(row), role, printable(row.qualified_name, 1000), row.linkage_name, row.unit,
        row.source_path, row.start_line, row.end_line, (),
    )  # fmt: skip


def draft_contract(
    contract_id: str,
    title: str,
    snapshot: SnapshotRef,
    build_profile: str,
    graph: CallGraph,
    entries: Iterable[str],
    internal: Iterable[str] = (),
) -> ComponentContract:
    """A contract without assumptions or preconditions, for a person to complete."""
    chosen = {key: FunctionRole.INTERNAL for key in internal} | {key: FunctionRole.ENTRY for key in entries}
    rows = [contract_function(graph.rows[key], role) for key, role in sorted(chosen.items())]
    return ComponentContract(contract_id, title, snapshot, build_profile, tuple(rows), (), (), (), (), ())


def scoped_functions(contract: ComponentContract, graph: CallGraph) -> tuple[dict[str, str], dict[str, str]]:
    """Contract function ID to inventory key, and the reason for each that has no single definition."""
    ids = {function_id(row): key for key, row in graph.rows.items() if row.outside is None}
    found: dict[str, str] = {}
    missing: dict[str, str] = {}
    for item in contract.functions:
        if item.function_id in ids:
            found[item.function_id] = ids[item.function_id]
            continue
        rows = [
            row
            for row in graph.rows.values()
            if row.outside is None
            and row.linkage_name == item.linkage_name
            and (row.unit == item.unit if item.unit else row.unit is None or row.source_path == item.source_path)
        ]
        if len(rows) == 1:
            found[item.function_id] = rows[0].key
        elif rows:
            names = ", ".join(sorted(function_id(r) for r in rows))
            missing[item.function_id] = f"the build has {len(rows)} different definitions; name one of {names}"
        else:
            missing[item.function_id] = "the build has no compiled definition of this function"
    taken: dict[str, str] = {}
    for name, key in found.items():
        if taken.setdefault(key, name) != name:
            raise ManifestError(f"{taken[key]} and {name} are the same compiled function")
    return found, missing


# -- assumptions -----------------------------------------------------------------


def _assumption(
    name: str,
    kind: AssumptionKind,
    statement: str,
    guarantor: Guarantor,
    detail: str,
    describes: Iterable[Dependency],
) -> ExternalAssumption:
    rows = tuple(sorted(describes, key=lambda d: d.key))
    return ExternalAssumption(
        name, kind, printable(statement), guarantor, printable(detail, 500), FormalRole.AMBIENT, None,
        AuthorKind.DETERMINISTIC, (), rows,
    )  # fmt: skip


def _limit(name: str) -> ExternalAssumption:
    """What rules take for granted about the whole program. A search of every program decides whether it holds."""
    limit = contracts.LIMITS[name]
    return replace(
        _assumption(limit_assumption_id("model", name), AssumptionKind.PROGRAM_CODE, limit.statement,
                    Guarantor.COMPONENT_OWNER, "for the rules of the support library", ()),
        source_refs=(limit.documentation,), not_used=tuple(UnusedName(item) for item in limit.names))


def base_assumptions(chain: Toolchain) -> list[ExternalAssumption]:
    """What every generated model leaves out, whatever function it is about."""
    support = support_tool()
    return [
        _assumption(
            "model:front-end-ir",
            AssumptionKind.TOOLCHAIN_BEHAVIOR,
            "The shipped program does what the compiler's unoptimized intermediate code does, for every input on "
            "which that code has no undefined behavior.",
            Guarantor.TOOLCHAIN,
            f"{chain.compiler.name} {chain.compiler.version}; the model is read from its output before any optimization.",
            [Dependency(DependencyKind.ENVIRONMENT, chain.compiler.name, chain.compiler.sha256)],
        ),
        _assumption(
            "model:stack-depth",
            AssumptionKind.MODEL_ABSTRACTION,
            "The thread has enough stack for every call the function makes.",
            Guarantor.DEPLOYMENT,
            "The model has no stack limit, so it never reports a stack overflow.",
            [Dependency(DependencyKind.SUPPORT_LIBRARY, support.name, support.sha256)],
        ),
        _assumption(
            "model:member-bounds",
            AssumptionKind.MODEL_ABSTRACTION,
            "An access that leaves a member, an element or a base class of an object but stays inside the same "
            "allocation is an error in the model only where the code names that part right at the access. All other "
            "accesses that may do so are listed with the function, those that only leave an element of an array under "
            "unchecked elements and the others under unchecked limits. A call of a function outside the "
            "model counts as using the memory that its description in the contract names, and without a description as "
            "using everything around each pointer that it can reach. A pointer that the function "
            "receives, reads from memory it did not write or gets from a function outside the model is bounded only by "
            "the memory that the contract describes. A parameter named under own objects counts as pointing to one whole "
            "object, so the lists hold only if the contract describes nothing before or behind that object.",
            Guarantor.TRANSLATOR,
            "The lists come from the compiled code and its debug information, and cover everything the function calls.",
            [_member_rule()],
        ),
    ]


ZERO_LENGTH = "model:zero-length-copy"


def _zero_length() -> ExternalAssumption:
    support = support_tool()
    return _assumption(
        ZERO_LENGTH,
        AssumptionKind.MODEL_ABSTRACTION,
        "A block copy, fill or comparison of zero bytes with an invalid pointer that is not null is harmless.",
        Guarantor.TOOLCHAIN,
        "The compiled code defines this case and the model follows it. The C and C++ standards leave it undefined.",
        [Dependency(DependencyKind.SUPPORT_LIBRARY, support.name, support.sha256)],
    )


FLOAT_ENVIRONMENT = "model:float-environment"


def _float_environment() -> ExternalAssumption:
    support = support_tool()
    return _assumption(
        FLOAT_ENVIRONMENT,
        AssumptionKind.ENVIRONMENT,
        "The thread keeps the processor's default floating-point settings: results are rounded to the nearest value, "
        "ties go to the even one, and very small (subnormal) numbers are not replaced by zero.",
        Guarantor.DEPLOYMENT,
        "The compiled code uses whatever is set. fesetround, or a library built with -ffast-math, can change it.",
        [Dependency(DependencyKind.SUPPORT_LIBRARY, support.name, support.sha256)],
    )


def one_thread(name: str, qualified_name: str, graph: CallGraph) -> ExternalAssumption:
    """Asked for each function, because one that shares memory between threads says nothing about the others."""
    return _assumption(
        outside_id("model:one-thread", name),
        AssumptionKind.CONCURRENCY,
        f"While {qualified_name[:1000]} runs, including everything it calls, no other thread or signal handler "
        "changes memory that it uses.",
        Guarantor.CALLER,
        "Whatever starts threads or installs signal handlers. The model runs one thread, so a data race would be "
        "invisible in it.",
        [Dependency(DependencyKind.PROGRAM, "program", graph.digest(DependencyKind.PROGRAM, "program"))],
    )


def nested_calls(name: str, qualified_name: str, nested: list[str], code: Dependency) -> ExternalAssumption:
    """Asked for each function, because here the stack that is needed can grow with the input."""
    more = f" and {len(nested) - 5} more" if len(nested) > 5 else ""
    shown = ", ".join(n[:200] for n in nested[:5])
    return _assumption(
        outside_id("model:nested-calls", name),
        AssumptionKind.MODEL_ABSTRACTION,
        f"While {qualified_name[:1000]} runs, the thread has enough stack for every nested call of functions that can "
        f"call themselves: {shown}{more}.",
        Guarantor.DEPLOYMENT,
        "How deep these calls nest can depend on the input. The model has no stack limit, so it never reports a stack "
        "overflow.",
        [code],
    )


def assumption_name(symbol: str) -> str:
    """The ID of the assumption that describes a function outside the model. Long names are shortened."""
    return outside_id("external", symbol)


def compiled_bodies(program: Program, graph: CallGraph, bodies: Iterable[Key]) -> tuple[CompiledBody, ...]:
    """Where ``bodies`` come from. Copies of one inline function count once."""
    keys = sorted({program.keys[body] for body in bodies})
    return tuple(CompiledBody(key, graph.rows[key].source_path, graph.rows[key].outside) for key in keys)


@dataclass(frozen=True)
class BlockingFunction:
    """A compiled function outside a contract that alone keeps a function of the contract from a model.

    An assumption with ``assumption_id`` would leave it out.
    """

    symbol: str
    assumption_id: str
    name: str
    bodies: tuple[CompiledBody, ...]

    @property
    def in_target(self) -> bool:
        return any(body.outside is None for body in self.bodies)

    def __str__(self) -> str:
        """The name and where the code is."""
        places = sorted({
            body.source_path + (f" in {body.outside.name}" if body.outside else "")
            for body in self.bodies
            if body.source_path
        })
        more = [f"{len(places) - 3} more files"] * (len(places) > 3)
        name = self.name if len(self.name) <= 200 else self.name[:197] + "..."
        return name + (f" ({', '.join([*places[:3], *more])})" if places else "")


def _described_ids(contract: ComponentContract) -> set[str]:
    return {without_type(row.assumption_id) for row in contract.assumptions}


def exports(program: Program) -> dict[str, list[tuple[str, str]]]:
    """The names that every unit can call, each with the bodies it can refer to."""
    result: dict[str, list[tuple[str, str]]] = {}
    for path, unit in program.digests.items():
        for name in (*unit.m.defines, *unit.m.aliases):
            if (target := unit.m.resolve(name)) in unit.m.defines and exported(unit.m, name):
                result.setdefault(name, []).append((path, target))
    return result


def boundary_names(program: Program) -> dict[str, list[tuple[str, str]]]:
    """The names of all compiled functions that an assumption can describe, each with its bodies.

    A function that only its own unit can call goes by its key in the inventory.
    """
    result = exports(program)
    for body, name in program.project.local.items():
        result.setdefault(name, []).append(body)
    return result


def described_functions(contract: ComponentContract, program: Program) -> frozenset[str]:
    """The compiled functions that the contract describes with an assumption ``external:<symbol>``."""
    ids = _described_ids(contract)
    return frozenset(symbol for symbol in boundary_names(program) if assumption_name(symbol) in ids)


def boundary_sources(
    contract: ComponentContract, program: Program, scoped: Mapping[str, str]
) -> dict[str, BoundarySource]:
    """The functions ``program`` leaves to assumptions, and what asks for each.

    Raises ``ManifestError`` if the contract does not allow it.
    """
    chosen, ids, bodies = program.project.boundary, _described_ids(contract), boundary_names(program)
    for item in contract.functions:
        key = scoped.get(item.function_id)
        own = {name for name in (item.linkage_name, key, program.by_key[key][1] if key else None) if name}

        def is_own(body: Key) -> bool:
            # Another unit can have a function of the same name that only it can call.
            return program.keys[body] == key if key and body in program.project.local else body[1] in own  # noqa: B023

        named = {symbol for symbol in own if symbol in chosen or assumption_name(symbol) in ids}
        named |= {symbol for symbol in chosen if any(map(is_own, bodies.get(symbol, ())))}
        if named:
            raise ManifestError(
                f"{item.function_id} is a function of the contract, so no assumption can replace its code; "
                f"remove {assumption_name(min(named))} or the boundary function of that name"
            )
    if unknown := sorted(chosen - {*bodies, *(s for unit in program.digests.values() for s in unit.m.declares)}):
        raise ManifestError(
            f"the build has no such functions: {', '.join(unknown[:10])}. The name of a function that only its own "
            "file can call ends with @ and the file it is in"
        )
    described = {symbol for symbol in bodies if assumption_name(symbol) in ids}
    if modeled := sorted(described - chosen):
        raise ManifestError(f"the contract describes these functions, but they are modeled: {', '.join(modeled[:10])}")
    return {
        symbol: BoundarySource.CONTRACT if symbol in described else BoundarySource.SETTING
        for symbol in sorted(chosen)
        if symbol in bodies
    }


@dataclass
class _Outside:
    """Pins for code the model describes by a rule instead of translating it."""

    program: Program
    graph: CallGraph
    installed: Installed
    origins: Origins

    def pins(self, unit: str, symbol: str) -> tuple[list[Dependency], str]:
        home = self.program.project.homes.get(symbol)
        keys = sorted({self.program.keys[k] for k in ([home] if home else self.program.resolve(unit, symbol))})
        if keys:
            rows = [Dependency(DependencyKind.LIBRARY, k, self.graph.digest(DependencyKind.FUNCTION_CLOSURE, k)) for k in keys]
            paths = sorted({self.graph.rows[k].source_path or "generated code" for k in keys})
            return rows, f"The build compiles its own copy ({', '.join(paths)}). The model uses a rule instead of that copy."
        if self.program.incomplete:
            return [Dependency(DependencyKind.LIBRARY, symbol, None)], (
                "No compiled definition was found, and part of the build did not compile, so the definition may be there."
            )
        return [Dependency(DependencyKind.LIBRARY, symbol, self.installed.digest(symbol))], self.installed.detail(symbol)

    def library(self, unit: str, symbol: str) -> ExternalAssumption:
        rows, detail = self.pins(unit, symbol)
        row = _assumption(
            outside_id("library", symbol),
            AssumptionKind.LIBRARY_BEHAVIOR,
            contracts.statement(symbol),
            Guarantor.LIBRARY,
            detail,
            rows,
        )
        return replace(row, limits=tuple(limit_assumption_id("model", name) for name in contracts.limits(symbol)))

    def storage(self, s: Storage) -> ExternalAssumption:
        """What a declaration says about storage that no unit of the build defines."""
        rows, detail = self.pins(s.unit, s.symbol)
        return _assumption(
            outside_id("storage", s.symbol),
            AssumptionKind.LIBRARY_BEHAVIOR,
            f"The program has one {'constant' if s.constant else 'variable'} {s.symbol} of {s.size} bytes, aligned to "
            f"{s.align}, that shares no byte with another variable. The build declares it and does not define it.",
            Guarantor.LIBRARY,
            detail,
            rows,
        )

    def external(self, unit: str, symbol: str, signature: str, fixed: int | None = None) -> ExternalAssumption:
        """``fixed`` is the number of arguments before the variable ones, for a function that has those."""
        rows, detail = self.pins(unit, symbol)
        more = "" if fixed is None else (
            f" It takes {fixed} fixed argument{'s' * (fixed != 1)} and then a variable number of others."
        )
        return _assumption(
            outside_id("external", symbol),
            AssumptionKind.LIBRARY_BEHAVIOR,
            f"{symbol}, compiled as {signature}, is not modeled. A result about its callers holds only for the "
            f"behavior of this function that the statement spells out.{more}",
            Guarantor.LIBRARY,
            detail,
            rows,
        )

    def ending(self, unit: str, symbol: str, signature: str) -> ExternalAssumption:
        rows, detail = self.pins(unit, symbol)
        return _assumption(
            outside_id("external", symbol),
            AssumptionKind.LIBRARY_BEHAVIOR,
            f"{symbol}, compiled as {signature}, ends the program. It never returns and never throws."
            + contracts.AT_EXIT.get(symbol, ""),
            Guarantor.LIBRARY,
            f"The code declares it as a function that does not return. {detail}",
            rows,
        )

    def unread(self, unit: str, symbol: str, caller: Dependency) -> ExternalAssumption:
        """The model stops at the call, so it cannot notice that an argument is bad."""
        rows, _ = self.pins(unit, symbol)
        return _assumption(
            outside_id("arguments", symbol),
            AssumptionKind.MODEL_ABSTRACTION,
            f"Every pointer passed to {symbol} is valid for what that function reads, including the end of each text.",
            Guarantor.TRANSLATOR,
            "The model ends at this call and does not check its arguments. Reading a bad one would be an error of its own.",
            [*rows, caller],
        )


# -- the manifest ------------------------------------------------------------------


def _listed(rows: Sequence[BlockingFunction]) -> str:
    """A list for a sentence, cut to half of ``ADVICE_LIMIT``."""
    names = [str(row) for row in rows]
    shown = [name for n, name in enumerate(names) if not n or sum(map(len, names[: n + 1])) <= ADVICE_LIMIT // 2]
    if len(shown) < len(names):
        shown.append(f"{len(names) - len(shown)} more")
    return " and ".join(filter(None, (", ".join(shown[:-1]), shown[-1])))


def refusal_detail(
    refused: Refused,
    done: Mapping[Key, Translated | Refused],
    name_of: Callable[[Key], str],
    readable: Callable[[str], str],
    origins: Origins,
    advice: str = "",
) -> tuple[NotModeledReason, str]:
    """The reason code, and a sentence for each thing that stopped the translation.

    What the function does itself comes before what the functions it calls do. A call is followed
    down to the first function that is refused for something of its own. ``advice`` comes last.
    """

    def place(r: Reason) -> str:
        if not r.file:
            return ""
        try:
            path = origins.locate(r.file)[0]
        except ValueError:
            path = r.file
        return f"{posixpath.normpath(path)}:{r.line}"

    def cause(key: Key, seen: frozenset[Key]) -> tuple[list[Key], Reason] | None:
        """The calls from ``key`` to the function that causes the refusal, and its first own reason."""
        found = done.get(key)
        if not isinstance(found, Refused) or key in seen:
            return None
        own = next((r for r in found.reasons if r.callee is None), None)
        if own is not None:
            return [key], own
        for r in found.reasons:
            assert r.callee is not None
            deeper = cause(r.callee, seen | {key})
            if deeper is not None:
                return [key, *deeper[0]], deeper[1]
        return None

    said: dict[tuple[bool, str], list[str]] = {}
    for r in refused.reasons:
        if r.callee is None:
            said.setdefault((False, f"It {plain(r.construct, readable(r.detail))}"), []).append(place(r))
            continue
        chain = cause(r.callee, frozenset())
        name = clipped(name_of(r.callee))
        if chain is None:
            text = f"It calls {name}, which is not modeled"
        else:
            keys, own = chain
            last = clipped(name_of(keys[-1]))
            where = place(own)
            text = f"It calls {name}, which " if len(keys) == 1 else f"It calls {name}, which needs {last}. {last} "
            text += plain(own.construct, readable(own.detail)) + (f" ({where})" if where else "")
        said.setdefault((True, text), []).append(place(r))
    lines = []
    for (called, text), places in sorted(said.items(), key=lambda row: row[0][0]):
        first = next((p for p in places if p), "")
        more = f", and in {len(places) - 1} more places" if len(places) > 2 else ", and in 1 more place" * (len(places) == 2)
        lines.append(f"{text}. Called at {first}{more}." if called and first else f"{text} ({first}{more})." if first else f"{text}.")
    shown: list[str] = []
    for i, line in enumerate(lines):
        line = line if len(line) <= 600 else line[:597] + "..."
        if sum(len(x) + 1 for x in shown) + len(line) + len(advice) > DETAIL_LIMIT - 40:
            shown.append(f"And {len(lines) - i} more reasons.")
            break
        shown.append(line)
    if advice:
        shown.append(advice)
    own_reasons = [r for r in refused.reasons if r.callee is None] or refused.reasons
    return refusal_reason(own_reasons[0].construct), printable("\n".join(shown), DETAIL_LIMIT)


class Unchecked(NamedTuple):
    """The accesses that may leave a part of an object, those that may leave an element of an array, and the
    parameters that both lists take for one whole object, with its size."""

    limits: list[Place]
    elements: list[Place]
    own: dict[int, int]


class ModelFacts:
    """What the models of a library decide, whatever Lean rejects. Of the contract only the descriptions of functions
    outside the model matter, for ``places``.

    Finding it takes most of the time for thousands of functions, so keep it for the next manifest of the same
    library and call graph."""

    def __init__(self, library: Library, graph: CallGraph) -> None:
        self.library, self.graph, self.limits, self.elements = library, graph, Limits(library), ElementLimits(library)
        self._digests: dict[Key, str] = {}
        #: By function and the descriptions of the functions outside the model that it can call.
        self._places: dict[tuple[Key, tuple[tuple[tuple[str, str], Uses], ...]], Unchecked] = {}
        self._stored: dict[Key, bool] = {}
        self._errors: dict[Key, frozenset[str]] = {}
        self._module_errors: dict[str, frozenset[str]] = {}

    @cached_property
    def inventory(self) -> DocumentRef:
        return self.graph.inventory.ref

    @cached_property
    def support(self) -> Tool:
        return support_tool()

    def digest(self, key: Key) -> str:
        if key not in self._digests:
            self._digests[key] = model_digest(self.library, key, self.support.sha256)
        return self._digests[key]

    def places(self, key: Key, described: Described) -> Unchecked:
        calls = self.library.externals(key) if described else {}
        own = sorted((symbol, type_) for symbol, types in calls.items() for type_ in types if (symbol, type_) in described)
        known = key, tuple((call, described[call]) for call in own)
        if known not in self._places:
            places, own = self.limits.checked(key, dict(known[1]))
            self._places[known] = Unchecked(places, self.elements.places(key, own, dict(known[1])), own)
        return self._places[known]

    def uses_stored_pointers(self, key: Key) -> bool:
        if key not in self._stored:
            self._stored[key] = self.limits.uses_stored_pointers(key)
        return self._stored[key]

    def errors(self, key: Key) -> frozenset[str]:
        if key not in self._errors:
            texts, known = self.library.texts(key), self._module_errors
            known.update((name, model_errors(text)) for name, text in texts.items() if name not in known)
            self._errors[key] = frozenset().union(*(known[name] for name in texts))
        return self._errors[key]


@dataclass
class _Builder:
    program: Program
    library: Library
    graph: CallGraph
    contract: ComponentContract
    chain: Toolchain
    origins: Origins
    rejected: Mapping[str, str]
    blocking: Mapping[str, Sequence[BlockingFunction]]
    different: Mapping[Key, str]
    facts: ModelFacts
    installed: Installed

    def __post_init__(self) -> None:
        self.translator, self.support = translator_tool(), self.facts.support
        self.outside = _Outside(self.program, self.graph, self.installed, self.origins)
        self.assumptions = {a.assumption_id: a for a in base_assumptions(self.chain)}
        self.base = tuple(self.assumptions)

    def ids(self, keys: Iterable[str], scoped: Mapping[str, str]) -> dict[str, str]:
        given = {key: name for name, key in scoped.items()}
        return {key: given.get(key) or function_id(self.graph.rows[key]) for key in keys}

    def note(self, item: ExternalAssumption) -> str:
        old = self.assumptions.setdefault(item.assumption_id, item)
        if old.statement != item.statement:
            # One unit may declare a function with other types, or as one that never returns.
            text = hashlib.sha256(item.statement.encode()).hexdigest()[:10]
            item = replace(item, assumption_id=f"{item.assumption_id}/{text}")
            old = self.assumptions.setdefault(item.assumption_id, item)
        if old != item:
            # The same symbol can name different code in different units. Keep every pin.
            merged = {d.key: d for d in (*old.describes, *item.describes)}
            self.assumptions[item.assumption_id] = replace(old, describes=tuple(merged[key] for key in sorted(merged)))
        return item.assumption_id

    def limits(self, used: Iterable[str]) -> set[str]:
        """What the rules among these assumptions take for granted, unless the contract says it in its own words."""
        own = {row.assumption_id for row in self.contract.assumptions}
        wanted = {item for name in used if name not in own for item in self.assumptions[name].limits}
        return {self.note(row) for row in map(_limit, contracts.LIMITS) if row.assumption_id in wanted}

    def boundary(self, sources: Mapping[str, BoundarySource], used: Iterable[str],
                 variables: Iterable[ModelVariable]) -> tuple[BoundaryFunction, ...]:
        """The functions left to assumptions. ``used`` and ``variables`` are what the models and the contract name."""
        about = self.about(used)
        bodies, local = boundary_names(self.program) if sources else {}, self.program.project.local
        code = Returning(self.program, self.graph, self.origins)
        throwing = {row.assumption_id for row in self.contract.assumptions if always_throws(row.lean_expr)}
        mutable = {row.name: row for row in variables if not row.constant}
        shared = [name for name, row in mutable.items() if in_library(row) or outside_id("storage", name) in about]
        writing = Writing(self.program, mutable, shared, self.called)
        rows = []
        for name, source in sources.items():
            ids = tuple(sorted(x for kind in ("external", "library") for x in about.get(outside_id(kind, name), ())))
            never, first = code.declared(bodies[name]), bodies[name][0]
            compiled = code.bodies(bodies[name])
            throws = all(row.exceptions and {why.kind for why in row.reasons} == {ReturnKind.THROWS} for row in compiled)
            # ``Outside`` refuses to say 'throws' of code that can be seen to return, but not of code that is unclear.
            unclear = any(why.kind is not ReturnKind.THROWS and not why.can_return for row in compiled for why in row.reasons)
            stops = {x for x in ids if x in self.assumptions and ends_program(self.assumptions[x].statement)}
            ending = (x for x in ids if x in stops or (
                (never or unclear) and not throws if x in throwing else never))
            symbol, unit = (first[1], self.program.canonical(first)[0]) if first in local else (name, None)
            changed = writing.changed(bodies[name])
            rows.append(BoundaryFunction.of(symbol, source, ids, compiled, tuple(ending), unit,
                                            changed.names, changed.reason))
        return tuple(rows)

    def linked(self, used: Iterable[str]) -> tuple[LinkedLibrary, ...]:
        """The libraries with only the functions that a model, or code that the contract describes, takes from them.
        ``used`` as in ``boundary``."""
        taken = {pin.subject for row in (*(self.assumptions[name] for name in used), *self.contract.assumptions)
                 for pin in row.describes
                 if pin.kind is DependencyKind.LIBRARY and pin.sha256 == self.installed.digest(pin.subject)}
        rows = (replace(row, symbols=tuple(symbol for symbol in row.symbols if symbol in taken)) for row in self.installed.libraries)
        return tuple(row for row in rows if row.symbols)

    def about(self, used: Iterable[str]) -> dict[str, tuple[str, ...]]:
        """All assumptions by the ID they have without the ending for the type. ``used`` as in ``boundary``."""
        out: dict[str, list[str]] = {}
        for name in sorted({*used, *(row.assumption_id for row in self.contract.assumptions)}):
            out.setdefault(without_type(name), []).append(name)
        return {stem: tuple(names) for stem, names in out.items()}

    def uncaught(self, code: Exceptions, rows: Iterable[ModelFunction], used: Iterable[str]) -> tuple[ProgramExceptions, ...]:
        about, name_of = self.about(used), self.program.project.outside_name
        return code.programs(self.contract, {row.function_id: row.key for row in rows if row.key in self.graph.rows},
                             lambda unit, symbol: about.get(assumption_name(name_of(unit, symbol)), ()))

    def searches(self, code: NamesUsed, rows: Iterable[ModelFunction], used: Iterable[str]) -> tuple[ProgramSearch, ...]:
        """What each program uses or defines of the names that a condition of the contract, or of a model, rules out."""
        names = WantedNames.of((*self.contract.assumptions, *(self.assumptions[name] for name in used)))
        return code.searches(self.contract, names, {row.function_id: row.key for row in rows if row.key in self.graph.rows})

    def assumption_ids(self, key: str, name: str, t: Translated) -> tuple[str, ...]:
        used = {*self.base, self.note(one_thread(name, self.graph.rows[key].qualified_name, self.graph))}
        table = self.library.table((t.unit, t.symbol)) or Table()
        rules = [*((t.unit, s) for s in t.contracts), *table.contracts]
        used |= {self.note(self.outside.library(unit, s)) for unit, s in rules}
        for s, sigs in t.externals.items():
            used |= {self.note(self.outside.external(t.unit, s, sig, t.variadic.get((s, sig)))) for sig in sigs}
        used |= {self.note(self.outside.external(unit, s, sig)) for s, (unit, sig) in table.outside.items()}
        used |= {self.note(self.outside.storage(s)) for s in self.library.state((t.unit, t.symbol)).values() if not s.defined}
        for s, sigs in t.endings.items():
            used |= {self.note(self.outside.ending(t.unit, s, sig)) for sig in sigs}
            if s in t.unread:
                used.add(self.note(self.outside.unread(t.unit, s, self.graph.dependency(DependencyKind.FUNCTION_CLOSURE, key))))
        if contracts.BLOCK.intersection(s for _, s in rules):
            used.add(self.note(_zero_length()))
        if t.rounds:
            used.add(self.note(_float_environment()))
        if nested := self.library.recursive(self.program.by_key[key]):
            code = self.graph.dependency(DependencyKind.FUNCTION_CLOSURE, key)
            names = sorted({self.called(k) for k in nested})
            used.add(self.note(nested_calls(name, self.graph.rows[key].qualified_name, names, code)))
        return tuple(sorted(used))

    def assumed(self, ids: Mapping[str, str]) -> dict[str, tuple[str, ...]]:
        """The assumptions of each modeled function."""
        rows = {}
        for key in sorted(ids):
            t = self.library.translated(self.program.by_key[key])
            if isinstance(t, Translated) and self.not_modeled(t, self.program.by_key[key], "") is None:
                rows[key] = self.assumption_ids(key, ids[key], t)
        return rows

    def described(self, used: Iterable[str]) -> Described:
        """What the functions outside the model do with their pointers, as far as the contract says it."""
        said = {row.assumption_id: row.lean_expr for row in self.contract.assumptions if row.library is None}
        found: dict[tuple[str, str], Uses | None] = {}
        for name in used:
            statement, text = self.assumptions[name].statement, said.get(name)
            try:
                call = Signature.read(statement)
            except ExpressionError:
                continue
            uses = read_uses(statement, text) if text else None
            # Two assumptions about the same type differ in the number of fixed arguments. A call does not show which it needs.
            place = call.symbol, call.compiled
            found[place] = uses if found.get(place, uses) == uses else None
        return {place: uses for place, uses in found.items() if uses is not None}

    def parameters(self, t: Translated, needs_ext: bool, needs_fuel: bool, nested: bool) -> tuple[ModelParameter, ...]:
        rows = [ModelParameter("ext", "behavior of functions that are not modeled", "Ext")] * needs_ext
        limit = "limit on loop iterations and on how deep calls nest" if nested else "limit on loop iterations"
        rows += [ModelParameter("fuel", limit, "Nat")] * needs_fuel
        unit = self.program.project.units[t.unit]
        shown = parameter_types(unit.module, unit.layout, t.function, self.program.places[t.unit].scope)
        for (name, ty), text in zip(t.program.params, shown, strict=True):
            rows.append(ModelParameter(name, printable(text, 5000), lean_type(ty)))
        return tuple(rows)

    def registers(self, t: Translated) -> tuple[RegisterLayout, ...]:
        """The members of each structure that the function gets or returns in a register with unused bytes."""
        unit, found = self.program.project.units[t.unit], self.program.project.registers(t.unit, t.symbol)
        scope = self.program.places[t.unit].scope
        specs = [*zip((name for name, _ in t.program.params), found.params, strict=True), (None, found.result)]
        return tuple(
            RegisterLayout(name, spec.size, tuple(
                RegisterMember(m.name, printable(source_type(unit.module, m.type, scope), 5000), m.offset, m.size, m.variant)
                for m in spec.members))
            for name, spec in specs if spec
        )  # fmt: skip

    def variables(self, key: Key) -> tuple[ModelVariable, ...]:
        return tuple(self.variable(s) for _, s in sorted(self.library.state(key).items()))

    def variable(self, s: Storage) -> ModelVariable:
        module, scope = self.program.project.units[s.unit].module, self.program.places[s.unit].scope
        name, text = variable_text(module, s.symbol, scope)
        guard = s.symbol.startswith("_ZGV")  # made by the compiler, without debug information
        return ModelVariable(s.name, printable(name, 5000), printable(text, 5000), s.size, s.constant,
                             False if guard else declared_const(module, s.symbol))

    def starts(self, code: Exceptions, rows: Iterable[ModelFunction]) -> tuple[tuple[VariableStart, ...], dict[str, str]]:
        names = {variable.name for row in rows for variable in row.variables if not variable.constant}
        return variable_starts(code, self.program.project.statics, names,
                               lambda s: not s.defined or in_library(self.variable(s)), self.called)

    def row(self, key: str, ids: Mapping[str, str], assumed: Mapping[str, tuple[str, ...]], described: Described) -> ModelFunction:
        place = self.graph.rows[key]
        definition = self.program.by_key[key]
        t = self.library.translated(definition)
        common = (
            ids[key], place.linkage_name, place.unit, place.qualified_name, place.source_path, place.start_line,
            place.end_line, place.compiler_generated, place.outside,
        )  # fmt: skip
        failed = self.not_modeled(t, definition, self.advice(ids[key]))
        if failed is not None or isinstance(t, Refused):
            assert failed is not None
            callees = tuple(sorted(ids[c] for c in place.callees if c in ids))
            reason, detail = failed
            return ModelFunction(
                *common, FunctionModelStatus.NOT_MODELED, None, None, (), None, (), callees[:MODEL_LIST_LIMIT], (), (), reason,
                detail, self.depends(key, ()),
            )  # fmt: skip
        module, table = self.library.entry(definition), self.library.table(definition)
        names = assumed[key]
        called = [*t.callees, *(table.functions if table else ())]
        callees = tuple(sorted({ids[self.program.keys[c]] for c in called}))
        found = self.facts.places(definition, described)
        unchecked, elements = (self.unchecked(definition, places) for places in (found.limits, found.elements))
        return ModelFunction(
            *common, FunctionModelStatus.MODELED, f"{module.name}.run",
            self.facts.digest(definition),
            self.parameters(t, module.needs_ext, module.needs_fuel, table is not None or bool(self.library.recursive(definition))),
            lean_type(t.program.ret), self.variables(definition), callees, names,
            error_kinds(self.facts.errors(definition)), None, None, self.depends(key, names), unchecked,
            self.registers(t), self.facts.uses_stored_pointers(definition),
            tuple(OwnObject(t.program.params[n][0], size) for n, size in sorted(found.own.items())),
            tuple(row for row in elements if row not in set(unchecked)),
            model_text_sha256=own_text_digest(self.library, definition, self.facts.support.sha256),
        )  # fmt: skip

    def unchecked(self, key: Key, places: Iterable[Place]) -> tuple[UncheckedLimit, ...]:
        """The accesses past a part of an object that the model does not report, with the calls that lead there."""
        rows: dict[tuple[str, int, int, str, str, int], UncheckedLimit] = {}
        for place in places:
            path, line, column = self.position(place.function, place.dbg) or (None, None, None)
            access = LimitAccess(place.access)
            # Compiled code that no line stands for has line 0.
            where = (path, line, column or None) if path and line else (None, None, None)
            for ref in place.called_from or (None,):
                at = self.position(key, ref)
                call = CallPlace(*(at[:2] if at and at[1] else (None, None))) if place.called_from else None
                order = (where[0] or "", where[1] or 0, where[2] or 0, access.value)
                rows[*order, call.source_path or "" if call else "", (call.line or 0) + 1 if call else 0] = UncheckedLimit(
                    *where, access, call
                )
        if len(rows) > PLACE_LIMIT:
            rows = {(*key[:4], "", 0): row for key, row in rows.items()}
        return tuple(row for _, row in sorted(rows.items(), key=lambda item: item[0]))[:PLACE_LIMIT]

    def not_modeled(self, t: Translated | Refused, key: Key, advice: str) -> tuple[NotModeledReason, str] | None:
        if isinstance(t, Refused):
            return refusal_detail(t, self.program.project.done, self.called, self.readable(t), self.origins, advice)
        if key in self.different:
            return NotModeledReason.SOURCE_UNAVAILABLE, printable(self.different[key], DETAIL_LIMIT)
        if self.different and (found := next((k for k in self.library.closure(key) if k in self.different), None)):
            text = f"It calls {self.called(found)}. {self.different[found]}"
            return NotModeledReason.DEPENDS_ON_UNMODELED, printable(text, DETAIL_LIMIT)
        own = [self.library.module(key).name, self.library.entry(key).name]
        for name in [*own, *self.library.texts(key)] if self.rejected else ():
            if name in self.rejected:
                first = next((x for x in self.rejected[name].splitlines() if x.strip()), "no message")
                code = NotModeledReason.TRANSLATOR_FAILURE if name in own else NotModeledReason.DEPENDS_ON_UNMODELED
                return code, printable(f"Lean rejected the generated module {name}: {first}"[:DETAIL_LIMIT])
        return None

    def advice(self, name: str) -> str:
        """Where the code belongs that stops a function which nothing else stops."""
        rows = self.blocking.get(name, ())
        target, library = [row for row in rows if row.in_target], [row for row in rows if not row.in_target]
        text = ["Only functions outside this contract stop it."] if rows else []
        if len(target) == 1:
            text.append(f"{target[0]} is compiled from the target, so it belongs in this contract or in another one.")
        elif target:
            text.append(f"{_listed(target)} are compiled from the target, so they belong in this contract or in others.")
        if library:
            text.append(f"{_listed(library)} {'is' if len(library) == 1 else 'are'} not part of the target.")
        return " ".join(text)

    def called(self, key: Key) -> str:
        found = self.program.keys.get(key)
        return short_name(self.graph.rows[found].qualified_name) if found else key[1]

    def readable(self, t: Refused) -> Callable[[str], str]:
        """Replaces the linker names in a detail, as far as the build defines the functions."""

        def name(m: re.Match[str]) -> str:
            found = self.program.project.body(t.unit, m[0])
            return clipped(self.called(found) if found else m[0])

        return lambda detail: re.sub(r"\b_Z\w+", name, detail)

    def depends(self, key: str, names: tuple[str, ...]) -> tuple[Dependency, ...]:
        return model_dependencies(key, names, self.contract, self.graph, self.translator, self.support)

    def absent(self, item: ContractFunction, why: str) -> ModelFunction:
        name = re.sub(r"[^A-Za-z0-9_$.@?]", "_", item.linkage_name or f"?{item.function_id}")
        return ModelFunction(
            item.function_id, name, item.unit, item.qualified_name, item.source_path,
            item.start_line, item.end_line, False, None, FunctionModelStatus.NOT_MODELED, None, None, (), None, (), (),
            (), (), NotModeledReason.SOURCE_UNAVAILABLE, printable(why),
            self.depends(symbol_key(name, item.unit), ()),
        )  # fmt: skip

    def sites(self, key: str) -> tuple[tuple[str, int, int] | None, ...]:
        definition = self.program.canonical(self.program.by_key[key])
        return tuple(self.position(definition, ref) for ref in self.library.module(definition).sites)

    def position(self, key: Key, ref: int | None) -> tuple[str, int, int] | None:
        """The source position that the debug information of a function's unit gives under ``ref``."""
        found = self.program.digests[key[0]].m.location(ref) if ref is not None else None
        path = self.origins.locate(posixpath.normpath(found[0]))[0] if found and found[0] else None
        return (path, found[1], found[2]) if found and path else None


def component_library(contract: ComponentContract, program: Program, graph: CallGraph) -> Library:
    """The library that the models of a contract come from. Whoever makes them again needs the same one."""
    scoped, _ = scoped_functions(contract, graph)
    return Library(program.project, program.canonical, given=callbacks.given(contract, program, scoped))


def build_manifest(
    program: Program,
    graph: CallGraph,
    contract: ComponentContract,
    chain: Toolchain,
    origins: Origins,
    manifest_id: str,
    *,
    also: Iterable[str] = (),
    library: Library | None = None,
    rejected: Mapping[str, str] | None = None,
    blocking: Mapping[str, Sequence[BlockingFunction]] | None = None,
    exceptions: Exceptions | None = None,
    installed: Installed | None = None,
    different: Mapping[Key, str] | None = None,
    uses: NamesUsed | None = None,
    facts: ModelFacts | None = None,
    cost: Cost = Cost(),
) -> ModelPackage:
    """Model the functions of a contract and everything the modeled ones call.

    ``graph`` must come from the inventory of ``program``. ``also`` names further inventory keys to report on.
    ``library`` is what ``component_library`` returned. ``rejected`` is what ``LeanBuild.compile`` returned
    for the modules of this library: a function that needs one of them is reported as not modeled. Without it,
    nothing here shows that Lean accepts the text. ``blocking`` is what ``blocking_functions`` in ``boundary``
    returned, and adds to the reasons of the functions it names. ``exceptions`` is for the same build, and
    saves reading its code again for each manifest. ``installed`` has the library files of the build. Without
    it, every outside function counts as one of the image in ``chain``. ``different`` has the functions for which the build has other code than a model would describe,
    with the reason, as ``BuildComparison`` in ``build_difference`` finds them. They and their callers get no
    model. Without it, nothing here shows that the models describe the code of the build. ``uses`` searches the
    same build for the names that a condition says no program uses. Without it, the libraries are not searched. ``facts`` is
    for the same library and call graph, and saves finding them again for each manifest.
    """
    if graph.inventory.build_profile != contract.build_profile:
        raise ManifestError("the inventory and the contract name different build profiles")
    if not graph.inventory.snapshot.same_source(contract.snapshot):
        raise ManifestError("the inventory and the contract describe different source")
    scoped, missing = scoped_functions(contract, graph)
    boundary = boundary_sources(contract, program, scoped)
    library = library or component_library(contract, program, graph)
    try:
        named = callbacks.named_functions(contract, program, library)
    except ValueError as error:
        raise ManifestError(str(error)) from None
    facts = facts or ModelFacts(library, graph)
    if facts.library is not library or facts.graph is not graph:
        raise ValueError("the facts are about another library or call graph")
    make = _Builder(program, library, graph, contract, chain, origins, rejected or {}, blocking or {},
                    different or {}, facts, installed or Installed(chain.image))
    try:
        pointed = named_variables(contract, program.project.statics, make.variable)
    except ValueError as error:
        raise ManifestError(str(error)) from None
    wanted = set(scoped.values()) | set(also)
    keys = set(wanted)
    for key in wanted:
        definition = program.by_key[key]
        if isinstance(library.translated(definition), Translated):
            keys |= {program.keys[k] for k in library.closure(definition)}
    ids = make.ids(keys, scoped)
    assumed = make.assumed(ids)
    described = make.described({name for names in assumed.values() for name in names})
    rows = [make.row(key, ids, assumed, described) for key in sorted(keys)]
    rows += [make.absent(item, missing[item.function_id]) for item in contract.functions if item.function_id in missing]
    modeled = [row.key for row in rows if row.modeled]
    modules = {name: text for key in modeled for name, text in library.texts(program.by_key[key]).items()}
    used = {name for row in rows for name in row.assumption_ids}
    used |= make.limits(used)
    for what, count, limit in (("modules", len(modules), MODEL_LIST_LIMIT), ("assumptions", len(used), MODEL_LIST_LIMIT),
                               ("named functions", len(named), LIST_LIMIT), ("named variables", len(pointed), LIST_LIMIT)):
        if count > limit:
            raise ManifestError(f"the component needs {count} {what} and a manifest holds {limit}; use smaller contracts")
    units = sorted({program.by_key[key][0] for key in keys}) or sorted(program.digests)[:1]
    captured = program.capture.units
    build = ModelBuild(
        contract.build_profile,
        chain.compiler,
        program.digests[units[0]].m.header.get("triple", "unknown"),
        tuple(TranslationUnit(u, (*captured[u].argv, *CAPTURE_FLAGS), str(captured[u].ir_sha256)) for u in units),
    )
    exceptions = exceptions or Exceptions(program, graph, origins)
    starts, start_modules = make.starts(exceptions, rows)
    manifest = ModelManifest(
        manifest_id=manifest_id,
        snapshot=graph.inventory.snapshot,
        contract=contract.ref,
        inventory=facts.inventory,
        generation=ModelGeneration.MECHANICAL,
        representation=RepresentationKind.LLVM_IR,
        build=build,
        translator=make.translator,
        support_library=make.support,
        lean_toolchain=chain.lean,
        modules=tuple(
            LeanModule(name, name.replace(".", "/") + ".lean", hashlib.sha256(text.encode()).hexdigest())
            for name, text in sorted(modules.items())
        ),
        functions=tuple(sorted(rows, key=lambda row: row.function_id)),
        generated_assumptions=tuple(a for name, a in sorted(make.assumptions.items()) if name in used),
        cost=cost,
        boundary_functions=make.boundary(boundary, used, (*pointed, *(variable for row in rows for variable in row.variables))),
        linked_libraries=make.linked(used),
        uncaught_exceptions=make.uncaught(exceptions, rows, used),
        variable_starts=starts,
        named_functions=named,
        named_variables=pointed,
        container_checks=(ContainerCheck.TREE_END,),
        searches=make.searches(uses or NamesUsed(exceptions, "nobody looked at them"), rows, used),
    )
    return ModelPackage(manifest, dict(sorted(modules.items())), start_modules,
                        {ids[key]: make.sites(key) for key in sorted(modeled)})
