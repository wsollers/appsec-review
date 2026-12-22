"""Describe the models of one component in the shared manifest format.

A manifest covers the functions its contract names and every modeled function they call. Each row
is either a Lean definition or the construct that stopped the translation. The manifest records how
the model was made and what it leaves out. It is no evidence that the model matches the program;
correspondence records hold that.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from appsec_review.lean.determination.component import ComponentContract, ContractFunction, ExternalAssumption
from appsec_review.lean.determination.dependencies import model_dependencies
from appsec_review.lean.determination.identity import Cost, Dependency, OutsideSource, SnapshotRef, Tool
from appsec_review.lean.determination.inventory import CallGraph, FunctionFingerprint
from appsec_review.lean.determination.model import (
    LeanModule,
    ModelBuild,
    ModelFunction,
    ModelManifest,
    ModelParameter,
    TranslationUnit,
)
from appsec_review.lean.determination.vocabulary import (
    AssumptionKind,
    AuthorKind,
    DependencyKind,
    FormalRole,
    FunctionModelStatus,
    FunctionRole,
    Guarantor,
    ModelGeneration,
    NotModeledReason,
    RepresentationKind,
)

from . import contracts
from .capture import CAPTURE_FLAGS
from .debuginfo import parameter_types
from .inventory import Origins, Places, Program, digest, printable, tool
from .leanprint import lean_type
from .library import Key, Library, support_digest
from .outcomes import error_kinds, model_errors, refusal_reason
from .translate import Reason, Refused, Translated

#: The shared format lists at most this many modules, assumptions and callees.
LIMIT = 1024
DETAIL_LIMIT = 2000


class ManifestError(ValueError):
    """The contract or the build cannot be described by one manifest."""


@dataclass(frozen=True)
class Toolchain:
    """What compiled the code and what will check the models. ``image`` holds the compiler and libraries."""

    compiler: Tool
    lean: Tool
    image: OutsideSource


@dataclass(frozen=True)
class ModelPackage:
    """A manifest, the Lean text of its modules and the source position of each model step.

    ``sites`` maps a function ID to ``(path, line, column)`` for each step number, or None for a
    step the compiler added. Positions are kept apart from the Lean text so that moving a function
    changes neither the model nor its digest.
    """

    manifest: ModelManifest
    modules: dict[str, str]
    sites: dict[str, tuple[tuple[str, int, int] | None, ...]]

    def source_map(self) -> str:
        return json.dumps(self.sites, sort_keys=True, separators=(",", ":")) + "\n"


def function_id(row: FunctionFingerprint) -> str:
    """A stable readable name. It changes only when the linker name or the owning unit does."""
    name = ".".join(re.sub(r"[^A-Za-z0-9_]+", "-", part) for part in row.qualified_name.split("::"))
    return f"{name.strip('._-')[:120].rstrip('._-') or 'function'}:{hashlib.sha256(row.key.encode()).hexdigest()[:10]}"


@cache
def translator_tool() -> Tool:
    here = Path(__file__).resolve().parent
    files = [p for p in here.glob("*.py") if p.name not in ("__init__.py", "regions.py")]
    return tool("lean-extract", "1", files)


def support_tool() -> Tool:
    return Tool("CxxModel", "1", support_digest())


def model_digest(library: Library, key: Key, support_sha256: str) -> str:
    """The digest of a model: the text of its module, of every module it calls and of the support library."""
    modules = sorted((library.module(k) for k in library.closure(key)), key=lambda m: m.name)
    return digest(support_sha256, *(x for m in modules for x in (m.name, m.text)))


def contract_function(row: FunctionFingerprint, role: FunctionRole) -> ContractFunction:
    """The contract entry for a compiled target function, under the ID a manifest gives it."""
    if row.outside is not None or row.source_path is None or row.start_line is None or row.end_line is None:
        raise ManifestError(f"{row.key} is not written in the target")
    return ContractFunction(
        function_id(row), role, printable(row.qualified_name, 1000), row.linkage_name, row.source_path,
        row.start_line, row.end_line, (),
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
    return ComponentContract(contract_id, title, snapshot, build_profile, tuple(rows), (), ())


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
            and (row.unit is None or row.source_path == item.source_path)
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


def base_assumptions(chain: Toolchain, graph: CallGraph) -> list[ExternalAssumption]:
    """What every generated model leaves out, whatever function it is about."""
    translator = Dependency(DependencyKind.TRANSLATOR, "lean-extract", translator_tool().sha256)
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
            "model:one-thread",
            AssumptionKind.CONCURRENCY,
            "While the function runs, no other thread or signal handler changes memory that it uses.",
            Guarantor.COMPONENT_OWNER,
            "The model runs one thread. A data race would be invisible in it.",
            [Dependency(DependencyKind.PROGRAM, "program", graph.digest(DependencyKind.PROGRAM, "program"))],
        ),
        _assumption(
            "model:stack-depth",
            AssumptionKind.MODEL_ABSTRACTION,
            "The thread has enough stack for every call the function makes.",
            Guarantor.DEPLOYMENT,
            "The model has no stack limit, so it never reports a stack overflow.",
            [translator],
        ),
        _assumption(
            "model:member-bounds",
            AssumptionKind.MODEL_ABSTRACTION,
            "An access that leaves one member of an object but stays inside the same allocation is reported only "
            "when the compiled access names the member's array.",
            Guarantor.TRANSLATOR,
            "A pointer to a member that was stored or passed on is bounded by its whole allocation.",
            [translator],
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


def _external_id(prefix: str, symbol: str) -> str:
    if len(symbol) > 150 or re.search(r"[^A-Za-z0-9._:@/+-]", symbol):
        symbol = f"{re.sub(r'[^A-Za-z0-9_]+', '-', symbol)[:120]}-{hashlib.sha256(symbol.encode()).hexdigest()[:10]}"
    return f"{prefix}:{symbol}"


@dataclass
class _Outside:
    """Pins for code the model describes by a rule instead of translating it."""

    program: Program
    graph: CallGraph
    chain: Toolchain
    origins: Origins

    def pins(self, unit: str, symbol: str) -> tuple[list[Dependency], str]:
        keys = sorted({self.program.keys[k] for k in self.program.resolve(unit, symbol)})
        if keys:
            rows = [Dependency(DependencyKind.LIBRARY, k, self.graph.digest(DependencyKind.FUNCTION_CLOSURE, k)) for k in keys]
            paths = sorted({self.graph.rows[k].source_path or "generated code" for k in keys})
            return rows, f"The build compiles its own copy ({', '.join(paths)}). The model uses a rule instead of that copy."
        if self.program.incomplete:
            return [Dependency(DependencyKind.LIBRARY, symbol, None)], (
                "No compiled definition was found, and part of the build did not compile, so the definition may be there."
            )
        return [Dependency(DependencyKind.LIBRARY, symbol, self.chain.image.sha256)], f"As installed in {self.chain.image.name}."

    def library(self, unit: str, symbol: str) -> ExternalAssumption:
        rows, detail = self.pins(unit, symbol)
        return _assumption(
            _external_id("library", symbol),
            AssumptionKind.LIBRARY_BEHAVIOR,
            contracts.statement(symbol),
            Guarantor.LIBRARY,
            detail,
            rows,
        )

    def external(self, unit: str, symbol: str, signature: str) -> ExternalAssumption:
        rows, detail = self.pins(unit, symbol)
        return _assumption(
            _external_id("external", symbol),
            AssumptionKind.LIBRARY_BEHAVIOR,
            f"{symbol}, compiled as {signature}, is not modeled. A result about its callers holds only for the "
            "behavior of this function that the statement spells out.",
            Guarantor.LIBRARY,
            detail,
            rows,
        )


# -- the manifest ------------------------------------------------------------------


def refusal_detail(reasons: Iterable[Reason], origins: Origins) -> tuple[NotModeledReason, str]:
    """The reason code and every distinct construct, the function's own before those of its callees."""
    rows = []
    for r in reasons:
        where = ""
        if r.file:
            try:
                path = origins.locate(r.file)[0]
            except ValueError:
                path = r.file
            where = f" at {path}:{r.line}:{r.column}"
        code = refusal_reason(r.construct)
        text = f"{r.construct}{': ' + r.detail if r.detail else ''}{where}".replace(origins.target + "/", "")
        rows.append((code is NotModeledReason.DEPENDS_ON_UNMODELED, code, text))
    rows.sort(key=lambda row: row[0])
    lines = list(dict.fromkeys(text for _, _, text in rows))
    shown: list[str] = []
    for i, line in enumerate(lines):
        line = line if len(line) <= 600 else line[:597] + "..."
        if sum(len(x) + 1 for x in shown) + len(line) > DETAIL_LIMIT - 40:
            shown.append(f"and {len(lines) - i} more")
            break
        shown.append(line)
    return rows[0][1], printable("\n".join(shown), DETAIL_LIMIT)


@dataclass
class _Builder:
    program: Program
    library: Library
    graph: CallGraph
    contract: ComponentContract
    chain: Toolchain
    origins: Origins
    rejected: Mapping[str, str]

    def __post_init__(self) -> None:
        self.translator, self.support = translator_tool(), support_tool()
        self.outside = _Outside(self.program, self.graph, self.chain, self.origins)
        self.assumptions = {a.assumption_id: a for a in base_assumptions(self.chain, self.graph)}
        self.base = tuple(self.assumptions)

    def ids(self, keys: Iterable[str], scoped: Mapping[str, str]) -> dict[str, str]:
        given = {key: name for name, key in scoped.items()}
        return {key: given.get(key) or function_id(self.graph.rows[key]) for key in keys}

    def note(self, item: ExternalAssumption) -> str:
        old = self.assumptions.setdefault(item.assumption_id, item)
        if old != item:
            # The same symbol can name different code in different units. Keep every pin.
            merged = {d.key: d for d in (*old.describes, *item.describes)}
            self.assumptions[item.assumption_id] = _assumption(
                old.assumption_id, old.kind, old.statement, old.guarantor, old.guarantor_detail, merged.values()
            )
        return item.assumption_id

    def assumption_ids(self, t: Translated) -> tuple[str, ...]:
        used = set(self.base)
        used |= {self.note(self.outside.library(t.unit, s)) for s in t.contracts}
        used |= {self.note(self.outside.external(t.unit, s, sig)) for s, sig in t.externals.items()}
        if contracts.BLOCK.intersection(t.contracts):
            used.add(self.note(_zero_length()))
        return tuple(sorted(used))

    def parameters(self, t: Translated, needs_ext: bool, needs_fuel: bool) -> tuple[ModelParameter, ...]:
        rows = [ModelParameter("ext", "behavior of functions that are not modeled", "Ext")] * needs_ext
        rows += [ModelParameter("fuel", "limit on loop iterations", "Nat")] * needs_fuel
        unit = self.program.project.units[t.unit]
        shown = parameter_types(unit.module, unit.layout, t.function, self.program.places[t.unit].scope)
        for (name, ty), text in zip(t.program.params, shown, strict=True):
            rows.append(ModelParameter(name, printable(text, 5000), lean_type(ty)))
        return tuple(rows)

    def row(self, key: str, ids: Mapping[str, str]) -> ModelFunction:
        place = self.graph.rows[key]
        definition = self.program.by_key[key]
        t = self.library.translated(definition)
        common = (
            ids[key], place.linkage_name, place.unit, place.qualified_name, place.source_path, place.start_line,
            place.end_line, place.compiler_generated, place.outside,
        )  # fmt: skip
        failed = self.not_modeled(t, definition)
        if failed is not None or isinstance(t, Refused):
            assert failed is not None
            callees = tuple(sorted(ids[c] for c in place.callees if c in ids))
            reason, detail = failed
            return ModelFunction(
                *common, FunctionModelStatus.NOT_MODELED, None, None, (), None, callees[:LIMIT], (), (), reason, detail,
                self.depends(key, ()),
            )  # fmt: skip
        module = self.library.module(definition)
        closure = [self.library.module(k) for k in self.library.closure(definition)]
        names = self.assumption_ids(t)
        errors: set[str] = set()
        for m in closure:
            errors |= self.errors(m.name, m.text)
        callees = tuple(sorted({ids[self.program.keys[c]] for c in t.callees}))
        return ModelFunction(
            *common, FunctionModelStatus.MODELED, f"{module.name}.run",
            model_digest(self.library, definition, self.support.sha256),
            self.parameters(t, module.needs_ext, module.needs_fuel), lean_type(t.program.ret), callees, names,
            error_kinds(errors), None, None, self.depends(key, names),
        )  # fmt: skip

    def not_modeled(self, t: Translated | Refused, key: Key) -> tuple[NotModeledReason, str] | None:
        if isinstance(t, Refused):
            return refusal_detail(t.reasons, self.origins)
        own = self.library.module(key).name
        for name in [own, *(self.library.module(k).name for k in self.library.closure(key))]:
            if name in self.rejected:
                first = next((x for x in self.rejected[name].splitlines() if x.strip()), "no message")
                code = NotModeledReason.TRANSLATOR_FAILURE if name == own else NotModeledReason.DEPENDS_ON_UNMODELED
                return code, printable(f"Lean rejected the generated module {name}: {first}"[:DETAIL_LIMIT])
        return None

    def errors(self, name: str, text: str) -> frozenset[str]:
        if not hasattr(self, "_errors"):
            self._errors: dict[str, frozenset[str]] = {}
        if name not in self._errors:
            self._errors[name] = model_errors(text)
        return self._errors[name]

    def depends(self, key: str, names: tuple[str, ...]) -> tuple[Dependency, ...]:
        return model_dependencies(key, names, self.contract, self.graph, self.translator, self.support)

    def absent(self, item: ContractFunction, why: str) -> ModelFunction:
        name = item.linkage_name or f"?{item.function_id}"
        return ModelFunction(
            item.function_id, re.sub(r"[^A-Za-z0-9_$.@?]", "_", name), None, item.qualified_name, item.source_path,
            item.start_line, item.end_line, False, None, FunctionModelStatus.NOT_MODELED, None, None, (), None, (), (),
            (), NotModeledReason.SOURCE_UNAVAILABLE, printable(why), self.depends(name, ()),
        )  # fmt: skip

    def sites(self, key: str) -> tuple[tuple[str, int, int] | None, ...]:
        definition = self.program.canonical(self.program.by_key[key])
        module = self.program.digests[definition[0]].m
        out: list[tuple[str, int, int] | None] = []
        for ref in self.library.module(definition).sites:
            found = module.location(ref) if ref is not None else None
            out.append((self.origins.locate(found[0])[0], found[1], found[2]) if found and found[0] else None)
        return tuple(out)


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
    cost: Cost = Cost(),
) -> ModelPackage:
    """Model the functions of a contract and everything the modeled ones call.

    ``graph`` must come from the inventory of ``program``. ``also`` names further inventory keys to
    report on. ``rejected`` is what ``LeanBuild.compile`` returned for the modules of this library: a
    function that needs one of them is reported as not modeled. Without it, nothing here shows that
    Lean accepts the text.
    """
    if graph.inventory.build_profile != contract.build_profile:
        raise ManifestError("the inventory and the contract name different build profiles")
    if not graph.inventory.snapshot.same_source(contract.snapshot):
        raise ManifestError("the inventory and the contract describe different source")
    library = library or Library(program.project, program.canonical)
    make = _Builder(program, library, graph, contract, chain, origins, rejected or {})
    scoped, missing = scoped_functions(contract, graph)
    wanted = set(scoped.values()) | set(also)
    keys = set(wanted)
    for key in wanted:
        definition = program.by_key[key]
        if isinstance(library.translated(definition), Translated):
            keys |= {program.keys[k] for k in library.closure(definition)}
    ids = make.ids(keys, scoped)
    rows = [make.row(key, ids) for key in sorted(keys)]
    rows += [make.absent(item, missing[item.function_id]) for item in contract.functions if item.function_id in missing]
    modeled = [row.key for row in rows if row.modeled]
    modules = {m.name: m.text for m in (library.module(program.by_key[key]) for key in modeled)}
    used = {name for row in rows for name in row.assumption_ids}
    for what, count in (("modules", len(modules)), ("assumptions", len(used))):
        if count > LIMIT:
            raise ManifestError(f"the component needs {count} {what} and a manifest holds {LIMIT}; use smaller contracts")
    units = sorted({program.by_key[key][0] for key in keys}) or sorted(program.digests)[:1]
    captured = program.capture.units
    build = ModelBuild(
        contract.build_profile,
        chain.compiler,
        program.digests[units[0]].m.header.get("triple", "unknown"),
        tuple(TranslationUnit(u, (*captured[u].argv, *CAPTURE_FLAGS), str(captured[u].ir_sha256)) for u in units),
    )
    manifest = ModelManifest(
        manifest_id=manifest_id,
        snapshot=graph.inventory.snapshot,
        contract=contract.ref,
        inventory=graph.inventory.ref,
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
    )
    return ModelPackage(manifest, dict(sorted(modules.items())), {ids[key]: make.sites(key) for key in sorted(modeled)})
