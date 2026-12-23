"""Inputs on which a search saw the compiled code do something that the model of it does not do.

The comparison of a function runs inputs of its own and can miss such a case. A search for a
counterexample then finds it by accident. The model is wrong there, whatever claim the search was
about, so no refutation may rest on the function in any contract that models the same code.

A new model does not end this by itself, because nobody has run the input with it. It ends when the
code changes, or when a comparison has run the input again and both agree. An open result that no tried
run of the model matched also ends with the model, which may then settle it in another way.
"""
from __future__ import annotations

from collections.abc import Iterable

from appsec_review.storage.atomic import canonical_json_sha256

from .identity import DocumentRef
from .inventory import CallGraph
from .model import CASE_LIMIT, FunctionCorrespondence, ModelDisagreement, ModelFunction, ModelManifest
from .vocabulary import DependencyKind, DisagreementKind

_SEEN_LIMIT = 4000


def model_disagreement(kind: DisagreementKind, function_id: str, manifest: ModelManifest, graph: CallGraph,
                       claim: DocumentRef, seen: str, case: str | None = None,
                       log_sha256: str | None = None) -> ModelDisagreement:
    """The record of one input that the search for ``claim`` tried on a modeled function.

    Without the input, because nobody has it or it is too large, no later comparison can run it again.
    """
    row = manifest.function(function_id)
    code = graph.digest(DependencyKind.FUNCTION_CLOSURE, row.key) if row is not None else None
    if row is None or row.model_sha256 is None or code is None:
        raise ValueError(f"function {function_id} has no model or no code to disagree about")
    name = canonical_json_sha256([kind.value, manifest.contract.id, function_id, code, row.model_sha256,
                                  claim.sha256, seen if case is None else case])
    return ModelDisagreement(f"disagreement:{name}", manifest.snapshot, kind, manifest.contract.id, function_id,
                             row.key, code, row.model_sha256, claim,
                             case if case is not None and len(case) <= CASE_LIMIT else None, seen[:_SEEN_LIMIT],
                             log_sha256)


def against(row: ModelFunction | None, graph: CallGraph,
            items: Iterable[ModelDisagreement]) -> tuple[ModelDisagreement, ...]:
    """Those that are about the code of this function and still count with its model."""
    return () if row is None else tuple(
        item for item in items if item.function_key == row.key
        and item.code_sha256 == graph.digest(DependencyKind.FUNCTION_CLOSURE, row.key)
        and (item.kind is DisagreementKind.DIFFERS or item.model_sha256 == row.model_sha256))


def standing(items: Iterable[ModelDisagreement],
             records: Iterable[FunctionCorrespondence]) -> tuple[ModelDisagreement, ...]:
    """Each one once, without those whose input a comparison has run again with agreement.

    Those about other code stay, because a later round can have the old code again.
    """
    again = {digest for row in records if row.tested is not None for digest in row.tested.rechecked}
    return tuple({row.ref: row for row in items if row.ref.sha256 not in again}.values())
