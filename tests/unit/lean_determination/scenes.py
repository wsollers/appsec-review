"""The synthetic target of ``examples.py`` with the signatures a generated model really has."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Any, cast

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption, Precondition
from appsec_review.lean.determination.identity import Dependency
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.mapping import Choice, freeze
from appsec_review.lean.determination.model import LeanModule, ModelManifest, ModelParameter
from appsec_review.lean.determination.proposition import FrozenProposition, LeanStatement, Property
from appsec_review.lean.determination.render import Question, Reading, describe, read_question, render_statement
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.extract import manifest as generator
from appsec_review.lean.extract.contracts import LIBC
from tests.unit.lean_determination.examples import Target, agent, sha

T, K = V.PropertyTemplate, V.ModelErrorKind
COPY = (("p", "const uint8_t *", "Ptr"), ("n", "size_t", "BitVec 64"), ("out", "uint8_t *", "Ptr"),
        ("cap", "size_t", "BitVec 64"))
SCALE = (("fuel", "", "Nat"), ("count", "uint32_t", "BitVec 32"), ("each", "uint32_t", "BitVec 32"))
NO_UB = Property(T.NO_UNDEFINED_BEHAVIOR)


def ensures(text: str) -> Property:
    return Property(T.POSTCONDITION, ensures=text)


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
        manifest = replace(manifest, contract=contract.ref, generated_assumptions=generated, modules=(
            LeanModule(model, "parse.lean", sha(model)),
            *(row for row in manifest.modules if row.module != "Model.t.parse")),
                           functions=tuple(replace(row, **changes) if row.function_id == "parse" else row
                                           for row in manifest.functions))
        return cls(contract, manifest, graph)

    def ending(self, *symbols: str, function_id: str = "parse") -> Scene:
        """The same records if the function can call these, each of which never returns."""
        rows = tuple(left_open(symbol, None if symbol in LIBC else "void (ptr)", ends=True) for symbol in symbols)
        ids = tuple(row.assumption_id for row in rows)
        return replace(self, manifest=replace(
            self.manifest, generated_assumptions=(*self.manifest.generated_assumptions, *rows),
            functions=tuple(replace(row, assumption_ids=(*row.assumption_ids, *ids))
                            if row.function_id == function_id else row for row in self.manifest.functions)))

    def question(self, asked: Property) -> Question:
        function = self.manifest.function("parse")
        assert function is not None
        return read_question(asked, function, self.contract, self.manifest)

    def statement(self, asked: Property) -> LeanStatement:
        return render_statement(self.question(asked))

    def freeze(self, claim: Claim, asked: Property = NO_UB, function_id: str = "parse",
               **changes: Any) -> FrozenProposition | DeterminationResult:
        choice = Choice(function_id, asked, "It is where the failure would show.", agent("chooser"), **changes)
        return freeze(claim, choice, self.contract, self.manifest, self.graph)

    def frozen(self, claim: Claim, asked: Property = NO_UB, **changes: Any) -> FrozenProposition:
        result = self.freeze(claim, asked, **changes)
        assert isinstance(result, FrozenProposition), result.explanation
        return result

    def reading(self, claim: Claim, proposition: FrozenProposition) -> Reading:
        return describe(proposition, claim, self.contract, self.manifest)
