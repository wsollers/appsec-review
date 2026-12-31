"""The synthetic target of ``examples.py`` with the signatures a generated model really has."""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import patch

from appsec_review.lean.determination import render
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.blind_spots import hint_of
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption, Precondition
from appsec_review.lean.determination.describing import expand, pin_descriptions
from appsec_review.lean.determination.failures import faults_of, needs_classes
from appsec_review.lean.determination.identity import Dependency, symbol_key
from appsec_review.lean.determination.inventory import CODE_DEPENDENCIES, CallGraph
from appsec_review.lean.determination.libraries import LibraryDescriptions, LibraryUse
from appsec_review.lean.determination.mapping import Choice, freeze
from appsec_review.lean.determination.model import LeanModule, ModelManifest, ModelParameter, ModelVariable
from appsec_review.lean.determination.proposition import FrozenProposition, LeanStatement, Property
from appsec_review.lean.determination.render import (
    Form,
    Question,
    Reading,
    describe,
    read_question,
    read_versions,
    render_statement,
)
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.extract import manifest as generator
from appsec_review.lean.extract.contracts import LIBC
from tests.unit.lean_determination.examples import Target, agent, sha

T, K = V.PropertyTemplate, V.ModelErrorKind
COPY = (("p", "const uint8_t *", "Ptr"), ("n", "size_t", "BitVec 64"), ("out", "uint8_t *", "Ptr"),
        ("cap", "size_t", "BitVec 64"))
SCALE = (("fuel", "", "Nat"), ("count", "uint32_t", "BitVec 32"), ("each", "uint32_t", "BitVec 32"))
NO_UB = Property(T.NO_UNDEFINED_BEHAVIOR)
UNITS = ("src/server.cpp", "src/tool.cpp")


@contextmanager
def only(form: Form) -> Iterator[None]:
    """Statements are written as if only this form would fit."""
    source = render._source
    with patch.object(render, "_source", lambda rows, name, imports, _=None: source(rows, name, imports, form)):
        yield


def ensures(text: str) -> Property:
    return Property(T.POSTCONDITION, ensures=text)


def named(claim: Claim, asked: Property, faults: tuple[V.ModelErrorKind, ...] = ()) -> tuple[V.FailureClass, ...]:
    """The kinds of failure that an author of this statement would name, if one has to name them."""
    if not needs_classes(claim):
        return ()
    if hint := hint_of(claim):
        faults = hint.error_kinds
    found = {kind for kind in V.FailureClass if faults_of([kind]) & {*faults}} | {
        T.POSTCONDITION: {V.FailureClass.WRONG_VALUE}, T.GUARDED_EFFECT: {V.FailureClass.CHECK_BYPASSED},
        T.BOUNDED_OUTPUT: {V.FailureClass.OVER_LIMIT}}.get(asked.template, set())
    return tuple(sorted(found or {V.FailureClass.ENDLESS_LOOP}))


def left_open(symbol: str, compiled: str | None, ends: bool = False) -> ExternalAssumption:
    """What the model generator writes about a function outside the model, or one that ``ends`` the program.

    One without a compiled type has a rule in the support library.
    """
    pins = [Dependency(V.DependencyKind.LIBRARY, symbol, sha("libc"))], "As installed in the image."
    stand_in = SimpleNamespace(pins=lambda unit, name: pins)
    if compiled is None:
        return generator._Outside.library(cast(Any, stand_in), "unit", symbol)
    write = generator._Outside.ending if ends else generator._Outside.external
    return write(cast(Any, stand_in), "unit", symbol, compiled)


@dataclass(frozen=True)
class Scene:
    """Records in which ``parse`` has the given signature and preconditions."""

    contract: ComponentContract
    manifest: ModelManifest
    graph: CallGraph

    @classmethod
    def of(cls, *needs: str, target: Target = Target(), parameters: tuple[tuple[str, str, str], ...] = COPY,
           result: str = "BitVec 32", model: str = "Model.t.parse", pin: tuple[V.DependencyKind, str] | None = None,
           outside: Mapping[str, tuple[str, str | None]] | None = None, **changes: Any) -> Scene:
        """``outside`` gives the compiled type of each function outside the model, and what is assumed about it.

        A name such as ``log/2`` is a second type of ``log``, which the generator records in its own row.
        """
        graph, contract, manifest = target.graph, target.contract, target.manifest
        assumption = contract.assumptions[0]
        if pin is not None:
            assumption = replace(assumption, describes=(*assumption.describes, graph.dependency(*pin)))
        rows = tuple(Precondition(f"p{number}", f"need {number}", text, (assumption.assumption_id,))
                     for number, text in enumerate(needs))
        generated = tuple(replace(left_open(name.partition("/")[0], compiled), assumption_id=f"external:{name}")
                          for name, (compiled, _) in (outside or {}).items())
        stated = tuple(replace(row, statement="It does what its manual says.", formal_role=V.FormalRole.HYPOTHESIS,
                               lean_expr=text, origin=V.AuthorKind.HUMAN)
                       for row, (_, text) in zip(generated, (outside or {}).values()) if text is not None)
        if outside is not None:
            parameters = (("ext", "behavior of functions that are not modeled", "Ext"), *parameters)
            changes = {"assumption_ids": tuple(row.assumption_id for row in generated), **changes}
        contract = replace(contract, assumptions=(assumption, *stated), functions=tuple(
            replace(row, preconditions=rows) if row.function_id == "parse" else row for row in contract.functions))
        changes = {"model_symbol": f"{model}.run", "result_type": result,
                   "parameters": tuple(ModelParameter(*row) for row in parameters), **changes}
        own = {row.name: row for row in changes.get("variables", ())}
        manifest = replace(manifest, contract=contract.ref, generated_assumptions=generated, named_variables=tuple(
            own.get(name) or ModelVariable(name, name, "char[256]", 256, False) for name in contract.variable_names), modules=(
            LeanModule(model, "parse.lean", sha(model)),
            *(row for row in manifest.modules if row.module != "Model.t.parse")),
                           functions=tuple(replace(row, **changes) if row.function_id == "parse" else row
                                           for row in manifest.functions))
        return cls(contract, manifest, graph)

    def using(self, *described: tuple[LibraryDescriptions, LibraryUse]) -> Scene:
        """The same records if the contract uses these libraries, as the model generation job leaves it."""
        uses = tuple(replace(use, terms=None) for _, use in described)
        contract = pin_descriptions(expand(replace(self.contract, libraries=uses), {
            library.library_id: library for library, _ in described}), self.manifest)
        return replace(self, contract=contract, manifest=replace(self.manifest, contract=contract.ref))

    def ending(self, *symbols: str, function_id: str = "parse") -> Scene:
        """The same records if the function can call these, each of which never returns."""
        rows = tuple(left_open(symbol, None if symbol in LIBC else "void (ptr)", ends=True) for symbol in symbols)
        ids = tuple(row.assumption_id for row in rows)
        return replace(self, manifest=replace(
            self.manifest, generated_assumptions=(*self.manifest.generated_assumptions, *rows),
            functions=tuple(replace(row, assumption_ids=(*row.assumption_ids, *ids))
                            if row.function_id == function_id else row for row in self.manifest.functions)))

    def compiled_twice(self, *names: str, needs: tuple[str, ...] | None = None, listed: bool = True,
                       **changes: Any) -> Scene:
        """The same records if ``names``, by default ``parse``, are compiled in both ``UNITS``.

        The ID of the second version of ``parse`` is ``parse_b``. ``needs`` are its preconditions and
        ``changes`` are about its model. Without ``listed`` the contract does not have it.
        """
        names = names or ("parse",)
        new = [(name, f"{name}{end}", symbol_key(name, unit), unit) for name in names
               for end, unit in zip(("", "_b"), UNITS)]
        ids: dict[tuple[str, str | None], str] = {(name, unit): item for name, item, _, unit in new}
        keys = {(name, unit): key for name, _, key, unit in new}
        graph = CallGraph(replace(self.graph.inventory, functions=tuple(
            replace(row, unit=unit, callees=tuple(sorted(keys.get((key, unit or UNITS[0]), key) for key in row.callees)))
            for row in self.graph.inventory.functions for unit in (UNITS if row.linkage_name in names else (None,)))))
        contract, manifest = self.contract, self.manifest
        assumptions = tuple(replace(row, describes=tuple(
            graph.dependency(pin.kind, key) if pin.kind in CODE_DEPENDENCIES else pin for pin in row.describes
            for key in ([keys[pin.subject, unit] for unit in UNITS] if pin.subject in names else [pin.subject])))
            for row in contract.assumptions)
        own = tuple(Precondition(f"q{number}", f"second need {number}", text, (assumptions[0].assumption_id,))
                    for number, text in enumerate(needs or ()))
        contract = replace(contract, assumptions=assumptions, functions=tuple(
            replace(row, unit=unit, function_id=ids.get((row.function_id, unit), row.function_id),
                    preconditions=own if needs is not None and unit == UNITS[1] else row.preconditions)
            for row in contract.functions
            for unit in ((UNITS if listed else UNITS[:1]) if row.function_id in names else (None,))))
        changed = {"model_symbol": "Model.t.parse_b.run", **changes}
        module = str(changed["model_symbol"] or "Model.t.parse_b.run").removesuffix(".run")
        rows = [replace(row, unit=unit, function_id=ids.get((row.function_id, unit), row.function_id),
                        callees=tuple(sorted(ids.get((key, unit or UNITS[0]), key) for key in row.callees)))
                for row in manifest.functions for unit in (UNITS if row.function_id in names else (None,))]
        return replace(self, contract=contract, graph=graph, manifest=replace(
            manifest, contract=contract.ref, inventory=graph.inventory.ref,
            modules=(*manifest.modules, LeanModule(module, f"{module}.lean", sha(module))),
            functions=tuple(sorted((replace(row, **changed) if row.function_id == "parse_b" else row for row in rows),
                                   key=lambda row: row.function_id))))

    def question(self, asked: Property) -> Question:
        function = self.manifest.function("parse")
        assert function is not None
        return read_question(asked, function, self.contract, self.manifest)

    def statement(self, asked: Property) -> LeanStatement:
        function = self.manifest.function("parse")
        assert function is not None
        return render_statement(*read_versions(asked, function, self.contract, self.manifest).questions)

    def in_form(self, form: Form, asked: Property = NO_UB) -> LeanStatement:
        with only(form):
            return self.statement(asked)

    def freeze(self, claim: Claim, asked: Property = NO_UB, function_id: str = "parse",
               **changes: Any) -> FrozenProposition | DeterminationResult:
        changes = {"failure_classes": named(claim, asked, changes.get("claimed_error_kinds", ())), **changes}
        choice = Choice(function_id, asked, "It is where the failure would show.", agent("chooser"), **changes)
        return freeze(claim, choice, self.contract, self.manifest, self.graph)

    def frozen(self, claim: Claim, asked: Property = NO_UB, **changes: Any) -> FrozenProposition:
        result = self.freeze(claim, asked, **changes)
        assert isinstance(result, FrozenProposition), result.explanation
        return result

    def reading(self, claim: Claim, proposition: FrozenProposition) -> Reading:
        return describe(proposition, claim, self.contract, self.manifest)
