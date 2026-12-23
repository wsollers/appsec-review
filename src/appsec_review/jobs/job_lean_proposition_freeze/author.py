"""Ask a model which statement answers one claim, showing it the finding and the code and nothing else."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.inference import Infer
from appsec_review.lean import asking, validate_lean_document
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.expressions import EVERY, FACTS, Sort
from appsec_review.lean.determination.model import assumption_index
from appsec_review.lean.determination.proposition import Property, used_assumptions
from appsec_review.lean.determination.render import read_question
from appsec_review.lean.determination.rules import hint_for
from appsec_review.lean.determination.statement_check import FindingText
from appsec_review.lean.determination.vocabulary import ModelErrorKind, PropertyTemplate

from .inputs import Component
from .settings import PropositionFreezeSettings
from .source import Shown

ANSWER_FILE = "lean-statement-choice.schema.json"
WORKER_ID = "lean_statement_author"
AGENT_NAME = "statement-author"


@dataclass(frozen=True, slots=True)
class Answer:
    """``property`` is null when the author says that no template fits the finding."""

    function_id: str | None
    property: Property | None
    claimed_failure: str | None
    error_kinds: tuple[ModelErrorKind, ...]
    disputed_assumption_ids: tuple[str, ...]
    rationale: str


Reply = asking.Reply[Answer]


def _function(function_id: str, component: Component) -> dict[str, Any]:
    scoped, modeled = component.contract.function(function_id), component.manifest.function(function_id)
    assert scoped is not None and modeled is not None
    question = read_question(Property(PropertyTemplate.NO_UNDEFINED_BEHAVIOR), modeled, component.contract,
                             component.manifest)
    return {
        "function_id": function_id, "name": modeled.qualified_name, "role": scoped.role,
        "place": f"{modeled.source_path}:{modeled.start_line}-{modeled.end_line}",
        "parameters": [{"name": row.name, "source_type": row.source_type, "lean_type": row.lean_type}
                       for row in question.inputs],
        "result_lean_type": modeled.result_type,
        "preconditions": [{"statement": row.statement, "expression": row.lean_expr} for row in scoped.preconditions],
    }


def memory_facts() -> list[dict[str, Any]]:
    """What an expression may say about memory, taken from the statement library itself."""
    rows = []
    for name, fact in FACTS.items():
        letters = {Sort.POINTER: iter("pq"), Sort.NUMBER: iter("k" if name == "aligned" else "nk")}
        names = [next(letters[sort]) for sort in fact.takes]
        rows.append({"write": f"{name}({', '.join(names)})", "gives": fact.gives.value, "means": fact.means,
                     **({"only_after_the_call": True} if fact.after_only else {})})
    return [*rows, {"write": "every(i, n, C)", "gives": Sort.CONDITION.value, "means": EVERY}]


def describe_question(claim: Claim, component: Component, functions: Iterable[str],
                      templates: Iterable[PropertyTemplate], shown: Shown) -> dict[str, Any]:
    """Everything the author is told.

    Record IDs, scanner severity, alert state, commits and earlier decisions are left out, because
    they can tell the author what others think of the finding.
    """
    contract, manifest, chosen = component.contract, component.manifest, tuple(functions)
    finding = plain(FindingText.of(claim))
    hint = claim.hint or hint_for(claim.alert.rule_id if claim.alert else None, claim.cwe)
    named = assumption_index(contract, manifest)
    used = sorted({item for function in chosen for item in used_assumptions(function, contract, manifest)})
    symbols = {row.model_symbol.removesuffix(".run") for item in chosen for row in manifest.closure(item)
               if row.model_symbol}
    return {
        "finding": finding,
        "claimed_failure_needed": claim.statement is None,
        "templates": [row.value for row in templates],
        "error_kinds": ({"fixed_by_the_rule": [row.value for row in hint.error_kinds]} if hint else
                        {"choose_from": [row.value for row in ModelErrorKind]}),
        "functions": [_function(item, component) for item in chosen],
        "assumptions": [{"assumption_id": item, "kind": named[item].kind.value, "statement": named[item].statement,
                         **({"formal_text": named[item].lean_expr} if named[item].lean_expr else {})}
                        for item in used if item in named],
        "memory_facts": memory_facts(),
        "source": [plain(row) for row in shown.excerpts],
        "source_not_shown": list(shown.omitted),
        **({} if shown.excerpts else {"generated_lean": {
            name: component.modules[name] for name in sorted(symbols) if name in component.modules}}),
    }


def read_answer(raw: Any, summary: Mapping[str, Any], repository_root: Path) -> tuple[Answer | None, tuple[str, ...]]:
    """The answer, or what is wrong with its form. Whether it can be frozen is not checked here."""
    if not isinstance(raw, Mapping):
        return None, ("the answer is not a JSON object",)
    if errors := validate_lean_document(ANSWER_FILE, raw, repository_root):
        return None, tuple(errors)
    if raw["answer"] == "no_property":
        return Answer(None, None, None, (), (), raw["rationale"]), ()
    errors = []
    try:
        chosen = Property.from_mapping(raw["property"], "property")
    except ValueError as error:
        return None, (str(error),)
    if raw["function_id"] not in {row["function_id"] for row in summary["functions"]}:
        errors.append(f"function_id {raw['function_id']} is not one of the listed functions")
    failure = raw["claimed_failure"]
    pinned = summary.get("fixed", {}).get("claimed_failure")
    if summary["claimed_failure_needed"] and not failure and pinned is None:
        errors.append("claimed_failure must state the specific failure, because the finding states none")
    if not summary["claimed_failure_needed"] and failure is not None:
        errors.append("claimed_failure must be null, because the finding states its own failure")
    if errors:
        return None, tuple(errors)
    return Answer(raw["function_id"], chosen, pinned or failure, tuple(ModelErrorKind(row) for row in raw["error_kinds"]),
                  tuple(raw["disputed_assumption_ids"]), raw["rationale"]), ()


class Author(asking.ModelAgent[Answer]):
    """The model that chooses statements."""

    def __init__(self, repository_root: Path, run_root: Path, settings: PropositionFreezeSettings,
                 infer: Infer) -> None:
        super().__init__(repository_root, run_root, WORKER_ID, AGENT_NAME, profile=settings.models["default"],
                         retry=settings.retry, infer=infer,
                         read=lambda raw, asked: read_answer(raw, asked, repository_root))

    def choose(self, summary: Mapping[str, Any], claim: Claim, calls: int) -> tuple[Reply, ...]:
        paths = {row["path"] for row in summary["source"]} | {row.path for row in claim.locations}
        return self.answer(summary, tuple(sorted(paths)), claim.claim_id, calls)
