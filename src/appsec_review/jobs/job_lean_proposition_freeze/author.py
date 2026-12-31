"""Ask a model which statement answers one claim, showing it the finding and the code and nothing else."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.inference import Infer
from appsec_review.lean import asking, validate_lean_document
from appsec_review.lean.determination import failures
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import Precondition
from appsec_review.lean.determination.expressions import (
    CHAINED,
    DOUBLE,
    EVERY,
    FACTS,
    IS_SET,
    MEMBER,
    MEMBERS_SET,
    TOTAL,
    Sort,
    called,
    held_size,
    value_types,
)
from appsec_review.lean.determination.model import assumption_index
from appsec_review.lean.determination.proposition import Property, used_assumptions
from appsec_review.lean.determination.render import read_question
from appsec_review.lean.determination.rules import hint_for
from appsec_review.lean.determination.statement_check import FindingText, may_rule_out
from appsec_review.lean.determination.vocabulary import FailureClass, ModelErrorKind, PropertyTemplate

from .inputs import Component
from .settings import PropositionFreezeSettings
from .source import Shown

ANSWER_FILE = "lean-statement-choice.schema.json"
WORKER_ID = "lean_statement_author"
AGENT_NAME = "statement-author"


@dataclass(frozen=True, slots=True)
class Answer:
    """``property`` is null when the author says that no template fits the finding.

    ``assumptions`` says of each one that had to be answered, and of any other that does, whether it
    excludes what the finding reports.
    """

    function_id: str | None
    property: Property | None
    claimed_failure: str | None
    error_kinds: tuple[ModelErrorKind, ...]
    assumptions: tuple[tuple[str, bool], ...]
    rationale: str

    @property
    def disputed_assumption_ids(self) -> tuple[str, ...]:
        return tuple(name for name, excludes in self.assumptions if excludes)


Reply = asking.Reply[Answer]


_Conditions = tuple[tuple[str, str | None, bool], ...]


def _conditions(rows: Iterable[Precondition]) -> _Conditions:
    return tuple((row.statement, row.lean_expr, row.confirms_only) for row in rows)


def _written(rows: _Conditions) -> list[dict[str, Any]]:
    return [{"statement": statement, "expression": text, **({"not_assumed": True} if confirms_only else {})}
            for statement, text, confirms_only in rows]


def _function(function_id: str, others: Iterable[str], component: Component) -> dict[str, Any]:
    """``others`` are the other compiled versions that a statement about this function covers.

    ``answer_for`` lists the conditions of the contract that may turn out to be the reason why the
    finding is not real. The author has to take a position on each, so that none is missed.
    """
    others = tuple(others)
    scoped, modeled = component.contract.function(function_id), component.manifest.function(function_id)
    assert scoped is not None and modeled is not None
    question = read_question(Property(PropertyTemplate.NO_UNDEFINED_BEHAVIOR), modeled, component.contract,
                             component.manifest)
    used = used_assumptions(function_id, component.contract, component.manifest, others)
    asked = [item for item in used
             if (listed := component.contract.assumption(item)) is not None and may_rule_out(listed)]
    units: dict[_Conditions, list[str]] = {}
    for item in others:
        row = component.contract.function(item)
        assert row is not None
        units.setdefault(_conditions(row.preconditions), []).append(row.unit or "an unnamed unit")
    return {
        "function_id": function_id, "name": modeled.qualified_name, "role": scoped.role,
        "place": f"{modeled.source_path}:{modeled.start_line}-{modeled.end_line}",
        "parameters": [{"name": row.name, "source_type": row.source_type, "lean_type": row.lean_type}
                       for row in question.inputs],
        "result_lean_type": modeled.result_type,
        **({"structures_in_registers": [{"of": row.parameter or "result", "members": [
            {"name": called(item, row), "source_type": item.source_type, "size": item.size,
             **({"part_of_a_union": True} if item.variant else {})} for item in row.members]} for row in modeled.registers]}
           if modeled.registers else {}),
        "preconditions": _written(_conditions(scoped.preconditions)),
        "answer_for": asked, "also_assumes": [item for item in used if item not in asked],
        **({"unit": scoped.unit or "an unnamed unit", "other_compiled_versions": [
            {"units": names, "preconditions": _written(needs)} for needs, names in units.items()]} if units else {}),
    }


def _doubles(result_type: str) -> list[str]:
    """What an expression calls each ``double`` that a function returns."""
    kinds = () if held_size(result_type) is not None else value_types(result_type)
    return ["result" if len(kinds) == 1 else f"result.{part}" for part, kind in enumerate(kinds, 1) if kind == DOUBLE]


def memory_facts(functions: tuple[str, ...] = (), doubles: Iterable[str] = ()) -> list[dict[str, Any]]:
    """What an expression may say about memory, taken from the statement library itself.

    ``functions`` are the names that ``is_function`` can have, and ``doubles`` the values that a fact
    about a floating-point number can be about. Without one, such a fact cannot be used."""
    rows, doubles = [], sorted(set(doubles))
    for name, fact in FACTS.items():
        if name == "is_function":
            if functions:
                rows.append({"write": 'is_function(p, "name", ...)', "gives": fact.gives.value, "means": fact.means,
                             "names": list(functions)})
            continue
        if name == "in_variable":  # It needs a name, and only a contract's owner knows which one is meant.
            continue
        if Sort.REAL in fact.takes:
            if doubles:
                rows.append({"write": f"{name}(x)", "gives": fact.gives.value, "means": fact.means, "x": doubles})
            continue
        letters = {Sort.POINTER: iter("pq"), Sort.NUMBER: iter("k" if name == "aligned" else "nk")}
        names = [next(letters[sort]) for sort in fact.takes]
        rows.append({"write": f"{name}({', '.join(names)})", "gives": fact.gives.value, "means": fact.means,
                     **({"only_after_the_call": True} if fact.after_only else {})})
    return [*rows, {"write": "every(i, n, C)", "gives": Sort.CONDITION.value, "means": EVERY},
            {"write": "total(i, n, E) or total(i, n, E if C)", "gives": Sort.NUMBER.value, "means": TOTAL},
            {"write": "chained(i, n, k, E) or chained(i, n, k, E, C)", "gives": Sort.CONDITION.value, "means": CHAINED}]


def _member_facts() -> list[dict[str, Any]]:
    """What an expression may say about ``structures_in_registers``, which are values and not in memory."""
    return [{"write": "x.m.toNat or x.m.toInt", "gives": Sort.NUMBER.value, "means": MEMBER},
            {"write": f"{IS_SET}(x.m) or {IS_SET}(x)", "gives": Sort.CONDITION.value, "means": MEMBERS_SET}]


def describe_question(claim: Claim, component: Component, functions: Mapping[str, tuple[str, ...]],
                      templates: Iterable[PropertyTemplate], shown: Shown) -> dict[str, Any]:
    """Everything the author is told. ``functions`` gives each one's compiled versions, itself first.

    Record IDs, scanner severity, alert state, commits and earlier decisions are left out, because
    they can tell the author what others think of the finding.
    """
    contract, manifest = component.contract, component.manifest
    finding = plain(FindingText.of(claim))
    hint = claim.hint or hint_for(claim.alert.rule_id if claim.alert else None, claim.cwe)
    unnamed = failures.needs_classes(claim)
    fixed = [] if hint is None else [row.value for row in hint.error_kinds]
    named = assumption_index(contract, manifest)
    used = sorted({item for first, *others in functions.values()
                   for item in used_assumptions(first, contract, manifest, tuple(others))})
    symbols = {row.model_symbol.removesuffix(".run") for versions in functions.values() for item in versions
               for row in manifest.closure(item) if row.model_symbol}
    offered = [row for row in map(manifest.function, functions) if row is not None]
    members = any(row.registers for row in offered)
    doubles = [name for row in offered for name in _doubles(row.result_type or "Unit")]
    return {
        "finding": finding,
        "claimed_failure_needed": claim.statement is None,
        "templates": [row.value for row in templates],
        "error_kinds": {**({"fixed_by_the_rule": fixed} if fixed or hint and not unnamed else {}),
                        **({"choose_from": [row.value for row in ModelErrorKind]} if unnamed or hint is None else {})},
        **({"failure_classes": {
            "how_to_name": failures.HOW_TO_NAME,
            "choose_from": [{"failure_class": row.value, "means": text} for row, text in failures.MEANINGS.items()],
        }} if unnamed else {}),
        "functions": [_function(first, others, component) for first, *others in functions.values()],
        "assumptions": [{"assumption_id": item, "kind": named[item].kind.value, "statement": named[item].statement,
                         **({"formal_text": named[item].lean_expr} if named[item].lean_expr else {})}
                        for item in used if item in named],
        "memory_facts": [*memory_facts(manifest.function_names, doubles), *(_member_facts() if members else ())],
        "source": [plain(row) for row in shown.excerpts],
        "source_not_shown": list(shown.omitted),
        **({} if shown.excerpts else {"generated_lean": {
            name: component.modules[name] for name in sorted(symbols) if name in component.modules}}),
    }


def named_classes(raw: Any) -> frozenset[FailureClass]:
    """The kinds of failure that an answer names, also when the answer cannot be used for another reason."""
    rows = raw.get("failure_classes") if isinstance(raw, Mapping) else None
    return frozenset(row for row in FailureClass if row.value in rows) if isinstance(rows, list) else frozenset()


def _wrong_classes(raw: Mapping[str, Any], summary: Mapping[str, Any]) -> str | None:
    named = raw.get("failure_classes", ())
    if "failure_classes" not in summary:
        return "failure_classes must be left out, because the task does not ask for it" if named else None
    if unknown := sorted(set(named) - {row.value for row in FailureClass}):
        return f"failure_classes names {', '.join(unknown)}, which the task does not list"
    if "failure_classes" not in raw and not summary.get("fixed", {}).get("failure_classes"):
        return "failure_classes must list every kind of failure that the finding reports, or be empty if it reports none"
    return None


def read_answer(raw: Any, summary: Mapping[str, Any], repository_root: Path) -> tuple[Answer | None, tuple[str, ...]]:
    """The answer, or what is wrong with its form. Whether it can be frozen is not checked here."""
    if not isinstance(raw, Mapping):
        return None, ("the answer is not a JSON object",)
    if errors := validate_lean_document(ANSWER_FILE, raw, repository_root):
        return None, tuple(errors)
    fault = _wrong_classes(raw, summary)
    errors = [fault] if fault else []
    if raw["answer"] == "no_property":
        return (None, tuple(errors)) if errors else (
            Answer(None, None, None, (), (), raw["rationale"]), ())
    try:
        chosen = Property.from_mapping(raw["property"], "property")
    except ValueError as error:
        return None, (str(error),)
    function = next((row for row in summary["functions"] if row["function_id"] == raw["function_id"]), None)
    said = {row["assumption_id"]: row["excludes_finding"] for row in raw["assumptions"]}
    if function is None:
        errors.append(f"function_id {raw['function_id']} is not one of the listed functions")
    elif missing := [item for item in function["answer_for"] if item not in said]:
        errors.append(f"assumptions must answer every ID in answer_for of {raw['function_id']}, and leaves out "
                      + ", ".join(missing))
    if unknown := sorted(set(said) - {row["assumption_id"] for row in summary["assumptions"]}):
        errors.append(f"assumptions names {', '.join(unknown)}, which the task does not list")
    if len(said) != len(raw["assumptions"]):
        errors.append("assumptions names an assumption twice")
    failure = raw["claimed_failure"]
    pinned = summary.get("fixed", {}).get("claimed_failure")
    if summary["claimed_failure_needed"] and not failure and pinned is None:
        errors.append("claimed_failure must state the specific failure, because the finding states none")
    if not summary["claimed_failure_needed"] and failure is not None:
        errors.append("claimed_failure must be null, because the finding states its own failure")
    if errors or function is None:
        return None, tuple(errors)
    # What is said about an assumption that only another function relies on has no meaning here.
    kept = tuple((item, said[item]) for item in sorted(said) if item in function["answer_for"]
                 or said[item] and item in function["also_assumes"])
    return Answer(raw["function_id"], chosen, pinned or failure,
                  tuple(ModelErrorKind(row) for row in raw["error_kinds"]), kept, raw["rationale"]), ()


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
