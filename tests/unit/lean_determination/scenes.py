"""The synthetic target of ``examples.py`` with the signatures a generated model really has."""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract, Precondition
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.mapping import Choice, freeze
from appsec_review.lean.determination.model import LeanModule, ModelManifest, ModelParameter
from appsec_review.lean.determination.proposition import FrozenProposition, LeanStatement, Property
from appsec_review.lean.determination.render import Question, Reading, describe, read_question, render_statement
from appsec_review.lean.determination.result import DeterminationResult
from tests.unit.lean_determination.examples import Target, agent, sha

T, K = V.PropertyTemplate, V.ModelErrorKind
COPY = (("p", "const uint8_t *", "Ptr"), ("n", "size_t", "BitVec 64"), ("out", "uint8_t *", "Ptr"),
        ("cap", "size_t", "BitVec 64"))
SCALE = (("fuel", "", "Nat"), ("count", "uint32_t", "BitVec 32"), ("each", "uint32_t", "BitVec 32"))
NO_UB = Property(T.NO_UNDEFINED_BEHAVIOR)


def ensures(text: str) -> Property:
    return Property(T.POSTCONDITION, ensures=text)


@dataclass(frozen=True)
class Scene:
    """Records in which ``parse`` has the given signature and preconditions."""

    contract: ComponentContract
    manifest: ModelManifest
    graph: CallGraph

    @classmethod
    def of(cls, *needs: str, target: Target = Target(), parameters: tuple[tuple[str, str, str], ...] = COPY,
           result: str = "BitVec 32", model: str = "Model.t.parse", pin: tuple[V.DependencyKind, str] | None = None,
           **changes: Any) -> Scene:
        graph, contract, manifest = target.graph, target.contract, target.manifest
        assumption = contract.assumptions[0]
        if pin is not None:
            assumption = replace(assumption, describes=(*assumption.describes, graph.dependency(*pin)))
        rows = tuple(Precondition(f"p{number}", f"need {number}", text, (assumption.assumption_id,))
                     for number, text in enumerate(needs))
        contract = replace(contract, assumptions=(assumption,), functions=tuple(
            replace(row, preconditions=rows) if row.function_id == "parse" else row for row in contract.functions))
        changes = {"model_symbol": f"{model}.run", "result_type": result,
                   "parameters": tuple(ModelParameter(*row) for row in parameters), **changes}
        manifest = replace(manifest, contract=contract.ref, modules=(
            LeanModule(model, "parse.lean", sha(model)),
            *(row for row in manifest.modules if row.module != "Model.t.parse")),
                           functions=tuple(replace(row, **changes) if row.function_id == "parse" else row
                                           for row in manifest.functions))
        return cls(contract, manifest, graph)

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
