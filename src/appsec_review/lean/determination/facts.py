"""Facts about objects that the component's own code has to keep, and their proofs.

A ``data_invariant`` says what an object holds between calls. Nobody outside can guarantee that: a
defect in one of the object's own functions breaks it. So it is not simply believed. For every
function that the contract lists as establishing or keeping the fact there is one statement:

    for every input the function's preconditions allow, and for a keeping function with the fact
    itself true on entry, the call returns normally or throws, without undefined behaviour before
    that, and then the fact is true of the memory it leaves

If the wording for a function uses its result, only a normal return is accepted.

When all of these are proved, the fact holds between any two calls: some establishing function made
it true, and no function that ran since broke it. Functions may use other facts on entry, because
all facts are established and kept together, one call after the other.

This leaves three things to the independent check of the assumption: whether anything other than
these functions can change what the fact speaks of, whether the object is never used after an
ending function, and whether each wording for one function says the same as the fact.
``fact_needs`` finds by itself every member of the named classes that is in none of the lists.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import hashlib
from typing import Any, ClassVar

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Document, Fields, plain, read_lines
from .component import ComponentContract, ExternalAssumption, Precondition, split_name
from .expressions import ExpressionError, Scope, Term, condition, say, show
from .identity import Cost, Dependency, DocumentRef, Tool, read_cost, read_dependencies, read_ref
from .inventory import CallGraph
from .model import ModelManifest, assumption_index
from .proposition import LeanStatement, used_assumptions
from .render import ALLOCATIONS_SUCCEED, NotRendered, fact_question, render_statement
from .result import ProofEvidence, SatisfiabilityCheck
from .vocabulary import AssumptionKind, DependencyKind, FactPart, PropertyTemplate, UndecidedReason

FACT_STATEMENT_SCHEMA = "appsec-review/lean-fact-statement/1"
FACT_PROOF_SCHEMA = "appsec-review/lean-fact-proof/1"

NOT_ATTEMPTED = "no attempt to prove it is recorded"

# Facts of the expression language that say what memory contains, and not only that it is there.
_CONTENT = frozenset({"u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "ptr", "initialized", "plain",
                      "terminated", "strlen", "same"})


@dataclass(frozen=True, slots=True)
class FactStatement(Document):
    """What has to be proved about one function for one fact. Written by code from the contract.

    It names no contract and no manifest, so it stays the same document until something it rests on
    changes. ``assumption_ids`` are what the proof relies on, the fact itself included when it is
    needed on entry.
    """

    SCHEMA: ClassVar[str] = FACT_STATEMENT_SCHEMA

    statement_id: str
    fact: str
    part: FactPart
    function_id: str
    model_functions: tuple[str, ...]
    assumption_ids: tuple[str, ...]
    statement: LeanStatement
    reading: tuple[str, ...]
    depends_on: tuple[Dependency, ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> FactStatement:
        read = Fields(raw, "fact_statement")
        read.schema(cls.SCHEMA)
        result = cls(read.identifier("statement_id"), read.identifier("fact"), read.enum("part", FactPart),
                     read.identifier("function_id"),
                     read.scalars("model_functions", "identifier", limit=100_000, minimum=1),
                     read.scalars("assumption_ids", "identifier"),
                     LeanStatement.from_mapping(read.take("statement"), "fact_statement.statement"),
                     read_lines(read, "reading", 1), read_dependencies(read, "depends_on", 1))
        read.done()
        if result.function_id not in result.model_functions:
            raise ValueError("fact_statement.model_functions must include its own function")
        if (result.fact in result.assumption_ids) != (result.part is FactPart.KEPT):
            raise ValueError("fact_statement relies on its own fact exactly when the function has to keep it")
        return result

    @property
    def statement_sha256(self) -> str:
        return canonical_json_sha256({"statement": plain(self.statement)})

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.statement_id, self)


@dataclass(frozen=True, slots=True)
class FactProof(Document):
    """What became of proving one ``FactStatement``. Without a proof the fact is not established.

    ``satisfiability`` shows that some input is allowed, or the proof would say nothing. A situation
    that has to happen is not asked for, because the statement says the same of every end.
    ``unfinished`` means that the attempt broke off, so the next round makes it again. Any other
    failed attempt is repeated only when the statement or the search settings are different.
    """

    SCHEMA: ClassVar[str] = FACT_PROOF_SCHEMA

    statement: DocumentRef
    fact: str
    function_id: str
    satisfiability: SatisfiabilityCheck | None
    proof: ProofEvidence | None
    detail: str
    unfinished: bool
    settings_sha256: str
    cost: Cost

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> FactProof:
        read = Fields(raw, "fact_proof")
        read.schema(cls.SCHEMA)
        result = cls(
            read_ref(read, "statement"), read.identifier("fact"), read.identifier("function_id"),
            read.optional("satisfiability", lambda name: SatisfiabilityCheck.from_mapping(
                read.take(name), f"fact_proof.{name}")),
            read.optional("proof", lambda name: ProofEvidence.from_mapping(read.take(name), f"fact_proof.{name}")),
            read.text("detail", 20_000), read.boolean("unfinished"), read.sha256("settings_sha256"), read_cost(read))
        read.done()
        if result.unfinished and result.proof is not None:
            raise ValueError("fact_proof has a proof, so its attempt was finished")
        for row in (result.satisfiability, result.proof):
            if row is not None and row.proposition_sha256 != result.statement.sha256:
                raise ValueError("fact_proof holds evidence about another statement")
        return result

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.statement.document_id, self)

    def problem(self, checker: Tool) -> str | None:
        """Why this does not prove the statement, or None when it does."""
        if self.proof is None:
            return f"{'the attempt broke off' if self.unfinished else 'no proof was found'}: {self.detail}"
        if self.satisfiability is None or not self.satisfiability.satisfiable:
            return "it was not shown that any input is allowed, so the proof may say nothing"
        return "; ".join(self.proof.problems(self.statement.sha256, checker)) or None


@dataclass(frozen=True, slots=True)
class FactNeed:
    """One thing that has to be proved for a fact, or the reason why it cannot even be stated."""

    fact: str
    function_id: str | None
    statement: FactStatement | None
    problem: str | None


def _statement_id(fact: str, function_id: str) -> str:
    name = f"fact:{fact}:{function_id}"
    return name if len(name) <= 200 else f"fact:{hashlib.sha256(name.encode()).hexdigest()}"


def fact_statement(fact: ExternalAssumption, function_id: str, contract: ComponentContract, manifest: ModelManifest,
                   graph: CallGraph) -> FactStatement:
    """The statement for one listed function. Raises ``NotRendered`` when there is none."""
    assert fact.keepers is not None
    part = FactPart.KEPT if function_id in fact.keepers.kept_by else FactPart.ESTABLISHED
    function, scoped = manifest.function(function_id), contract.function(function_id)
    if function is None or scoped is None:
        raise NotRendered(UndecidedReason.FUNCTION_NOT_IN_SCOPE, f"{function_id} is not in the contract and its model")
    entry = part is FactPart.KEPT and not any(fact.assumption_id in row.assumption_ids for row in scoped.required)
    extra = (Precondition(fact.assumption_id, fact.statement, fact.keepers.wording(function_id) or fact.lean_expr,
                          (fact.assumption_id,)),) if entry else ()
    question = fact_question(fact, function, contract, manifest, extra)
    used = tuple(sorted({*used_assumptions(function_id, contract, manifest),
                         *(item for row in extra for item in row.assumption_ids)}))
    known, covered = assumption_index(contract, manifest), manifest.closure(function_id)
    claimed = question.term("ensures")
    reading = [
        f"{fact.assumption_id}: {fact.statement}",
        f"{function.qualified_name} {'keeps' if part is FactPart.KEPT else 'establishes'} it. For every allowed input it "
        f"returns normally{' or throws an exception' if question.may_throw else ''}, without undefined behaviour "
        "before that, and then this is true of "
        f"the memory it leaves: {say(claimed, False)}. In the exact notation: {show(claimed, False)}",
        *(f"Allowed means: {row.statement} In the exact notation: "
          f"{show(term) if term is not None else ALLOCATIONS_SUCCEED}" for row, term in question.preconditions),
    ]
    if question.stops:
        reading.append(f"The program may also stop in {', '.join(name for name, _ in question.stops)}. No object is "
                       "left then.")
    rows = [graph.dependency(DependencyKind.FUNCTION_CLOSURE, function.key),
            *(Dependency(DependencyKind.ASSUMPTION_TEXT, item, known[item].text_sha256) for item in used),
            *(Dependency(DependencyKind.MODEL, row.function_id, row.model_sha256) for row in covered)]
    return FactStatement(_statement_id(fact.assumption_id, function_id), fact.assumption_id, part, function_id,
                         tuple(row.function_id for row in covered), used, render_statement(question), tuple(reading),
                         tuple(sorted(rows, key=lambda row: row.key)))


def fact_needs(assumption_ids: Iterable[str], contract: ComponentContract, manifest: ModelManifest,
               graph: CallGraph) -> tuple[FactNeed, ...]:
    """Everything to prove for the facts among these assumptions, and for the facts those proofs use."""
    needs: list[FactNeed] = []
    done: set[str] = set()
    pending = sorted(set(assumption_ids))
    while pending:
        name = pending.pop()
        fact = contract.assumption(name)
        if name in done or fact is None or fact.keepers is None:
            continue
        done.add(name)
        found = _needs_of(fact, contract, manifest, graph)
        needs.extend(found)
        pending.extend(item for row in found if row.statement is not None for item in row.statement.assumption_ids)
    return tuple(sorted(needs, key=lambda row: (row.fact, row.function_id or "", row.problem or "")))


def _needs_of(fact: ExternalAssumption, contract: ComponentContract, manifest: ModelManifest,
              graph: CallGraph) -> list[FactNeed]:
    name, keepers = fact.assumption_id, fact.keepers
    assert keepers is not None
    listed = {row.key for item in keepers.listed if (row := manifest.function(item)) is not None}
    rows = [FactNeed(name, None, None, f"{row.qualified_name} ({key}) is a member of {split_name(row.qualified_name)[0]}, "
                     "and the contract does not say what it does to the fact")
            for key, row in sorted(graph.rows.items())
            if key not in listed and split_name(row.qualified_name)[0] in keepers.classes]
    if graph.inventory.incomplete_units:
        rows.append(FactNeed(name, None, None, "part of the target did not compile, so other functions that can change "
                             "the object are unknown"))
    if not keepers.established_by:
        rows.append(FactNeed(name, None, None, "the contract names no function that makes it true"))
    for item in (*keepers.established_by, *keepers.kept_by):
        try:
            rows.append(FactNeed(name, item, fact_statement(fact, item, contract, manifest, graph), None))
        except NotRendered as error:
            rows.append(FactNeed(name, item, None, error.explanation))
    return rows


def index_facts(rows: Iterable[FactProof], checker: Tool) -> dict[str, FactProof]:
    """The record that stands for each statement. One that proves it wins, because the kernel checked it."""
    standing: dict[str, FactProof] = {}
    for row in rows:
        known = standing.get(row.statement.sha256)
        if known is None or known.problem(checker) is not None:
            standing[row.statement.sha256] = row
    return standing


def relied_assumptions(assumption_ids: Iterable[str], needs: Iterable[FactNeed]) -> tuple[str, ...]:
    """These assumptions and every one that the proofs of the facts among them rely on."""
    return tuple(sorted({*assumption_ids, *(item for row in needs if row.statement is not None
                                            for item in row.statement.assumption_ids)}))


def relied_functions(functions: Iterable[str], needs: Iterable[FactNeed]) -> tuple[str, ...]:
    """These modeled functions and every one that the proofs run."""
    return tuple(sorted({*functions, *(item for row in needs if row.statement is not None
                                       for item in row.statement.model_functions)}))


def entry_problems(stated: Iterable[str], template: PropertyTemplate, assumption_ids: Iterable[str],
                   contract: ComponentContract, manifest: ModelManifest, graph: CallGraph) -> tuple[tuple[str, str], ...]:
    """Facts that these functions rely on but that may not hold where another listed function calls them.

    A fact holds between calls, not in the middle of one. If a listed function calls the function of
    the statement while the object is half changed, the statement does not cover that call. For
    undefined behaviour this does no harm: the fact's own proof runs the calling function with
    everything it calls. It does not for an ending function, which has no such proof.
    """
    found = []
    targets = [(item, row.key) for item in stated if (row := manifest.function(item)) is not None]
    for name in sorted(set(assumption_ids)):
        fact = contract.assumption(name)
        if fact is None or fact.keepers is None:
            continue
        proved = () if template is not PropertyTemplate.NO_UNDEFINED_BEHAVIOR else (
            *fact.keepers.established_by, *fact.keepers.kept_by)
        for item in fact.keepers.listed:
            caller = manifest.function(item)
            if caller is None or item in proved:
                continue
            found.extend((name, f"{caller.qualified_name} calls {target} itself, and {name} is not shown to hold at that "
                          "point") for target, key in targets if target != item and key in graph.closure(caller.key))
    return tuple(found)


def misfiled_state(function_ids: Iterable[str], contract: ComponentContract,
                   manifest: ModelManifest) -> tuple[tuple[str, str], ...]:
    """Conditions on nothing but what the object holds that are filed as the caller's duty.

    No caller can see to those by choosing arguments. Other cases need judgement, and the
    independent check asks about each assumption.
    """
    found: dict[str, str] = {}
    for item in function_ids:
        scoped, function = contract.function(item), manifest.function(item)
        if scoped is None or function is None:
            continue
        scope = Scope(tuple((row.name, row.lean_type.removeprefix("CxxModel.").strip()) for row in function.parameters
                            if (row.name, row.lean_type) not in (("ext", "Ext"), ("fuel", "Nat"))))
        for row in scoped.required:
            if row.lean_expr is None or row.lean_expr.strip() == ALLOCATIONS_SUCCEED:
                continue
            try:
                parts = _conjuncts(condition(row.lean_expr, scope))
            except ExpressionError:
                continue
            state = next((part for part in parts if _is_state(part)), None)
            for name in row.assumption_ids if state is not None else ():
                assumption = contract.assumption(name)
                if assumption is not None and assumption.kind is AssumptionKind.CALLER_OBLIGATION:
                    found.setdefault(name, f"{row.precondition_id} of {function.qualified_name} requires {show(state)}, "
                                     "which is what the object holds between calls, not something its caller passes")
    return tuple(sorted(found.items()))


def _conjuncts(term: Term) -> list[Term]:
    return [item for part in term.args for item in _conjuncts(part)] if term.op == "∧" else [term]


def _is_state(term: Term) -> bool:
    rows = list(term.walk())
    return ({row.name for row in rows if row.op == "parameter"} == {"this_"}
            and any(row.op == "fact" and row.name in _CONTENT for row in rows))
