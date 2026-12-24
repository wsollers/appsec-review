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
all facts are established and kept together, one call after the other. A fact that follows a pointer
mostly needs another one that says where the pointer leads. ``FactKeepers.needs`` names those, and a
keeping function may use each on entry. That is sound only if they hold whenever the fact itself does,
which ``_need_problems`` checks.

The functions may belong to several contracts. Then each contract states the same fact for its own
functions, and it is proved when it is proved in all of them. The first step may also lie outside:
a caller that creates the object with the fact already true. That is a ``caller_obligation`` of its
own, which the independent check judges, so a decision that needs it does not rest on proofs alone.

This leaves three things to the independent check of the assumption: whether anything other than
these functions can change what the fact speaks of, whether no function that needs the fact starts
after an ending function and before the fact is true again, and whether each wording for one function
says the same as the fact.
``facts_needed`` finds by itself every member of the named classes that is in none of the lists. Each is
something left to prove, with two exceptions. A static one receives no object. It could still change an
object that it is passed or finds, like any function outside the class, and is part of the first question.
The other exception is a member that cannot change the object: ``ModelManifest.fact_access`` has the
functions that can, found by following every pointer in the compiled programs. A decision names every
member that was left out for this reason.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
import hashlib
from typing import Any, ClassVar, NamedTuple, Protocol

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import MODEL_DEPENDENCY_LIMIT, MODEL_LIST_LIMIT, Document, Fields, optional_field, plain, read_lines
from .component import (
    ComponentContract,
    ContractFunction,
    ExternalAssumption,
    Precondition,
    constructed_class,
    split_name,
)
from .expressions import ERRNO, ExpressionError, Term, condition, parameters_of, say, show, variables_of
from .identity import Cost, Dependency, DocumentRef, Tool, read_cost, read_dependencies, read_ref
from .inventory import CallGraph
from .library_module import described_libraries, scope_with
from .model import ModelManifest, assumption_index
from .object_access import ObjectKind
from .proposition import LeanStatement, used_assumptions
from .render import ALLOCATIONS_SUCCEED, NotRendered, fact_question, render_statement
from .result import ProofEvidence, SatisfiabilityCheck, UnchangingMember
from .vocabulary import (
    AssumptionKind,
    DependencyKind,
    FactPart,
    PropertyTemplate,
    StandingAssumption,
    UndecidedReason,
)

FACT_STATEMENT_SCHEMA = "appsec-review/lean-fact-statement/1"
FACT_PROOF_SCHEMA = "appsec-review/lean-fact-proof/1"

NOT_ATTEMPTED = "no attempt to prove it is recorded"

# Facts of the expression language that say what memory contains, and not only that it is there.
_CONTENT = frozenset({"u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "ptr", "initialized", "plain",
                      "terminated", "strlen", "same", "string", "text", "has_text", "c_text", "has_c_text",
                      "map", "entry"})


@dataclass(frozen=True, slots=True)
class FactStatement(Document):
    """What has to be proved about one function for one fact. Written by code from the contract.

    It names no contract and no manifest, so it stays the same document until something it rests on
    changes. ``assumption_ids`` are what the proof relies on, the fact itself included when it is
    needed on entry. ``standing_assumptions`` is what relying on any fact takes for granted.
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
    standing_assumptions: tuple[StandingAssumption, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> FactStatement:
        read = Fields(raw, "fact_statement")
        read.schema(cls.SCHEMA)
        result = cls(read.identifier("statement_id"), read.identifier("fact"), read.enum("part", FactPart),
                     read.identifier("function_id"),
                     read.scalars("model_functions", "identifier", limit=100_000, minimum=1),
                     read.scalars("assumption_ids", "identifier", limit=MODEL_LIST_LIMIT),
                     LeanStatement.from_mapping(read.take("statement"), "fact_statement.statement"),
                     read_lines(read, "reading", 1),
                     read_dependencies(read, "depends_on", 1, limit=MODEL_DEPENDENCY_LIMIT),
                     read.optional("standing_assumptions", lambda name: read.enums(name, StandingAssumption)) or ())
        read.done()
        if result.function_id not in result.model_functions:
            raise ValueError("fact_statement.model_functions must include its own function")
        if (result.fact in result.assumption_ids) != (result.part is FactPart.KEPT):
            raise ValueError("fact_statement relies on its own fact exactly when the function has to keep it")
        if result.part is FactPart.KEPT and not result.standing_assumptions:
            raise ValueError("fact_statement relies on a fact, so it must say what that takes for granted")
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
        return DocumentRef.of(self.statement.id, self)

    def problem(self, checker: Tool, library_sha256: str | None = None) -> str | None:
        """Why this does not prove the statement, or None when it does. See ``ProofEvidence.problems``."""
        if self.proof is None:
            return f"{'the attempt broke off' if self.unfinished else 'no proof was found'}: {self.detail}"
        if self.satisfiability is None or not self.satisfiability.satisfiable:
            return "it was not shown that any input is allowed, so the proof may say nothing"
        return "; ".join(self.proof.problems(self.statement.sha256, checker, library_sha256)) or None


@dataclass(frozen=True, slots=True)
class FactNeed:
    """One thing that has to be proved for a fact, or the reason why it cannot even be stated."""

    fact: str
    function_id: str | None
    statement: FactStatement | None
    problem: str | None


@dataclass(frozen=True, slots=True)
class LeftOut:
    """Members that no contract lists for one fact, and that need no proof because they cannot change the object.

    This was found for the fact with ``content_sha256`` and the ``listed`` functions, given by inventory key.
    """

    content_sha256: str
    listed: tuple[str, ...]
    members: tuple[UnchangingMember, ...]


class Work(NamedTuple):
    """What one contract has to prove for one fact."""

    needs: tuple[FactNeed, ...]
    left_out: LeftOut | None


class Modeled(Protocol):
    """A contract with its model and the build that both are about."""

    @property
    def contract(self) -> ComponentContract: ...

    @property
    def manifest(self) -> ModelManifest: ...

    @property
    def graph(self) -> CallGraph: ...


class _Alone(NamedTuple):
    contract: ComponentContract
    manifest: ModelManifest
    graph: CallGraph


@dataclass(frozen=True, slots=True)
class ContractNeeds:
    """The facts of one contract that something relies on, and everything to prove for them there."""

    facts: tuple[str, ...]
    needs: tuple[FactNeed, ...]
    left_out: tuple[LeftOut, ...] = ()


def relying_on_facts(relies: bool) -> tuple[StandingAssumption, ...]:
    """What goes with everything that relies on a proved fact about an object."""
    return (StandingAssumption.NO_EARLIER_MEMORY_ERROR,) if relies else ()


def _statement_id(fact: str, function_id: str) -> str:
    name = f"fact:{fact}:{function_id}"
    return name if len(name) <= 200 else f"fact:{hashlib.sha256(name.encode()).hexdigest()}"


def _given(row: ExternalAssumption, lean_expr: str | None) -> Precondition:
    return Precondition(row.assumption_id, row.statement, lean_expr, (row.assumption_id,))


def _needed_on_entry(fact: ExternalAssumption, scoped: ContractFunction, contract: ComponentContract,
                     given: tuple[Precondition, ...]) -> tuple[Precondition, ...]:
    """The facts that this one needs, about the same object and in the words of the function that keeps it."""
    assert fact.keepers is not None
    own, rows = fact.keepers.worded(scoped.function_id), []
    known = {item for row in (*scoped.required, *given) for item in row.assumption_ids}
    for name in fact.keepers.needs:
        needed = contract.assumption(name)
        assert needed is not None and needed.keepers is not None
        words = needed.keepers.worded(scoped.function_id)
        if (words.object if words is not None else None) != (own.object if own is not None else None):
            raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, f"{fact.assumption_id} needs {name}, and the two "
                              f"name the object differently for {scoped.qualified_name}")
        apart = contract.assumption(words.apart_by) if words is not None and words.apart_by is not None else None
        for row, text in ((needed, words.lean_expr if words is not None else needed.lean_expr),
                          (apart, apart.lean_expr if apart is not None else None)):
            if row is not None and row.assumption_id not in known:
                known.add(row.assumption_id)
                rows.append(_given(row, text))
    return tuple(rows)


def fact_statement(fact: ExternalAssumption, function_id: str, contract: ComponentContract, manifest: ModelManifest,
                   graph: CallGraph) -> FactStatement:
    """The statement for one listed function. Raises ``NotRendered`` when there is none."""
    assert fact.keepers is not None
    part = FactPart.KEPT if function_id in fact.keepers.kept_by else FactPart.ESTABLISHED
    function, scoped = manifest.function(function_id), contract.function(function_id)
    if function is None or scoped is None:
        raise NotRendered(UndecidedReason.FUNCTION_NOT_IN_SCOPE, f"{function_id} is not in the contract and its model")
    entry = part is FactPart.KEPT and not any(fact.assumption_id in row.assumption_ids for row in scoped.required)
    extra = (_given(fact, fact.keepers.wording(function_id) or fact.lean_expr),) if entry else ()
    wording = fact.keepers.worded(function_id)
    apart = contract.assumption(wording.apart_by) if wording is not None and wording.apart_by is not None else None
    if apart is not None:
        extra += (_given(apart, apart.lean_expr),)
    if part is FactPart.KEPT:
        extra += _needed_on_entry(fact, scoped, contract, extra)
    question = fact_question(fact, function, contract, manifest, extra)
    # A call to outside code can keep the fact while the function is still making it true. What the statement takes from
    # that is shown by the proofs of the functions that such a call runs, not by this one, so the fact doesn't rest on itself.
    used = tuple(sorted({*used_assumptions(function_id, contract, manifest),
                         *(item for row in extra for item in row.assumption_ids)}
                        - ({fact.assumption_id} if part is FactPart.ESTABLISHED else set())))
    known, covered = assumption_index(contract, manifest), manifest.closure(function_id)
    claimed = question.term("ensures")
    reading = [
        f"{fact.assumption_id}: {fact.statement}",
        f"{function.qualified_name} {'keeps' if part is FactPart.KEPT else 'establishes'} it. For every allowed input it "
        f"returns normally{' or throws an exception' if question.may_throw else ''}, without undefined behaviour "
        "before that, and then this is true of "
        f"the memory it leaves: {say(claimed, False)}. In the exact notation: {show(claimed, False)}",
        "A run in which it uses an object that has been released or whose scope has ended does not count against this. "
        "Whatever relies on the fact takes for granted that no memory error happened earlier.",
        *((f"{function.qualified_name} does not receive the object. {question.named} stands for every address there may "
           "be, and the statement is about each one for which everything below is true before the call.",)
          if question.named is not None else ()),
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
                         tuple(sorted(rows, key=lambda row: row.key)),
                         relying_on_facts(any(known[item].internal for item in used)))


def facts_needed(relied: Mapping[str, Iterable[str]], components: Mapping[str, Modeled],
                 known: dict[tuple[str, str], Work] | None = None) -> dict[str, ContractNeeds]:
    """Everything to prove, in every contract, for the facts among the assumptions relied on in each.

    ``components`` holds every contract of the round by its ID. That includes the facts that the proofs
    use, and what other contracts have to prove for a fact they keep as well. ``known`` keeps what was
    worked out before for one contract and fact, because every statement is rendered for it.
    """
    known = {} if known is None else known
    found: dict[str, dict[str, Work]] = {name: {} for name in relied}
    pending = [(name, item) for name, ids in relied.items() for item in ids]
    while pending:
        contract_id, name = pair = pending.pop()
        component = components[contract_id]
        fact = component.contract.assumption(name)
        if fact is None or fact.keepers is None or name in found.setdefault(contract_id, {}):
            continue
        if pair not in known:
            known[pair] = _needs_of(fact, component, components)
        found[contract_id][name] = known[pair]
        pending.extend((contract_id, item) for row in known[pair].needs if row.statement is not None
                       for item in row.statement.assumption_ids)
        pending.extend((other, name) for other in fact.keepers.contracts if other in components)
    return {name: ContractNeeds(tuple(sorted(rows)), tuple(sorted(
        (row for part in rows.values() for row in part.needs),
        key=lambda row: (row.fact, row.function_id or "", row.problem or ""))), tuple(
            part.left_out for _, part in sorted(rows.items()) if part.left_out is not None))
        for name, rows in sorted(found.items())}


def fact_needs(assumption_ids: Iterable[str], contract: ComponentContract, manifest: ModelManifest,
               graph: CallGraph) -> tuple[FactNeed, ...]:
    """``facts_needed`` for one contract seen alone. A fact that others keep as well then stays unproved."""
    name = contract.contract_id
    return facts_needed({name: assumption_ids}, {name: _Alone(contract, manifest, graph)})[name].needs


def _shared(fact: ExternalAssumption, component: Modeled,
            components: Mapping[str, Modeled]) -> tuple[list[tuple[Modeled, ExternalAssumption]], list[str]]:
    """The contracts that state this fact with what each says, and why they do not state one fact together."""
    keepers, own = fact.keepers, component.contract.contract_id
    assert keepers is not None
    everyone, parts, problems = {own, *keepers.contracts}, [(component, fact)], []
    for name in keepers.contracts:
        other = components.get(name)
        said = other.contract.assumption(fact.assumption_id) if other is not None else None
        if other is None:
            problems.append(f"the functions of contract {name} keep it as well, and that contract has no model here")
        elif said is None or said.keepers is None:
            problems.append(f"the functions of contract {name} keep it as well, and that contract does not state it")
        elif (said.statement, said.lean_expr, set(said.keepers.classes)) != (
                fact.statement, fact.lean_expr, set(keepers.classes)):
            problems.append(f"contract {name} states it with other words, another expression or other classes")
        elif set(said.keepers.needs) != set(keepers.needs):
            problems.append(f"contract {name} does not name the same facts that it needs")
        elif {name, *said.keepers.contracts} != everyone:
            problems.append(f"contract {name} does not name the same contracts for it")
        elif other.manifest.inventory != component.manifest.inventory:
            problems.append(f"the model of contract {name} was made from another build")
        else:
            parts.append((other, said))
    return parts, problems


def _changing(fact: ExternalAssumption, manifest: ModelManifest, listed: set[str]) -> set[str] | None:
    """Every function that can change the object, by inventory key, or None if that is not known.

    Nobody can say what code outside the build does with memory of its own.
    """
    found = next((row for row in manifest.fact_access or () if row.assumption_id == fact.assumption_id), None)
    if found is None or not found.answers(fact.content_sha256, listed) or any(
            row.kind is ObjectKind.OUTSIDE for row in found.objects):
        return None
    return {row.key for row in found.functions}


def _needs_of(fact: ExternalAssumption, component: Modeled, components: Mapping[str, Modeled]) -> Work:
    contract, manifest, graph = component.contract, component.manifest, component.graph
    name, keepers = fact.assumption_id, fact.keepers
    assert keepers is not None
    parts, problems = _shared(fact, component, components)
    keeping = [(part, said.keepers) for part, said in parts if said.keepers is not None]
    listed = {row.key for part, said in keeping for item in said.listed
              if (row := part.manifest.function(item)) is not None}
    rows = [FactNeed(name, None, None, text) for text in problems]
    changing, unchanging = _changing(fact, manifest, listed), []
    for key, row in sorted(graph.rows.items()):
        kind = split_name(row.qualified_name)[0]
        if key in listed or row.receives_object is False or kind not in keepers.classes:
            continue
        # A new object holds nothing yet, so a constructor that writes nothing matters too. What generated and
        # library code writes is in ``changing`` under the functions that call it.
        if changing is not None and key not in changing and row.receives_object and row.in_target \
                and not row.compiler_generated and constructed_class(row.qualified_name) is None:
            unchanging.append(UnchangingMember(name, key, row.qualified_name))
        else:
            rows.append(FactNeed(name, None, None, f"{row.qualified_name} ({key}) is a member of {kind}, "
                                 "and the contract does not say what it does to the fact"))
    if graph.inventory.incomplete_units:
        rows.append(FactNeed(name, None, None, "part of the target did not compile, so other functions that can change "
                             "the object are unknown"))
    if not any(said.established_by or said.starts_by for _, said in keeping):
        rows.append(FactNeed(name, None, None, "the contract names no function that makes it true"))
    rows += [FactNeed(name, None, None, text) for text in (
        *_unpinned(fact, component), *_need_problems(fact, parts, component, components))]
    if _needs_itself(fact, component, components):
        rows.append(FactNeed(name, None, None, "the functions that make it true need it already, through a fact that "
                             "another contract states"))
    for item in (*keepers.established_by, *keepers.kept_by):
        try:
            rows.append(FactNeed(name, item, fact_statement(fact, item, contract, manifest, graph), None))
        except NotRendered as error:
            rows.append(FactNeed(name, item, None, error.explanation))
    return Work(tuple(rows), LeftOut(fact.content_sha256, tuple(sorted(listed)), tuple(unchanging)) if unchanging else None)


def _unpinned(fact: ExternalAssumption, component: Modeled) -> Iterator[str]:
    """The functions through which outside code changes the object and that it doesn't reach in the build.

    The assumption that says so names the code that leads there. Without these functions in it, a change of that code would
    go unnoticed, or the wrong code is named.
    """
    graph = component.graph
    for table in component.contract.assumptions:
        runs = sorted({item for row in table.elsewhere if fact.assumption_id in row.keeps for item in row.runs})
        if not runs or any(row.kind is DependencyKind.PROGRAM for row in table.describes):
            continue
        reached = set[str]().union(*(graph.closure(row.subject) for row in table.describes
                                     if row.kind is DependencyKind.FUNCTION_CLOSURE and row.subject in graph.rows))
        for item in runs:
            function = component.manifest.function(item)
            if function is None or function.key not in reached:
                yield (f"{table.assumption_id} says that calls to outside code run {function.qualified_name if function else item}"
                       ", and none of the functions whose code it describes can reach that one")


def _need_problems(fact: ExternalAssumption, parts: Iterable[tuple[Modeled, ExternalAssumption]], component: Modeled,
                   components: Mapping[str, Modeled]) -> Iterator[str]:
    """Why a fact in ``needs`` may be false of an object that this fact is still claimed for.

    Then the functions that keep this fact could not use it on entry. It has to begin wherever this one does and to end
    nowhere before it, for the same objects. The object is compared where the statement is written.
    """
    contract, keepers = component.contract, fact.keepers
    assert keepers is not None

    def names(function_ids: Iterable[str]) -> str:
        return ", ".join(sorted(row.qualified_name if (row := contract.function(item)) is not None else item
                                for item in function_ids))

    ending = {row.key for part, said in parts if said.keepers is not None for item in said.keepers.ended_by
              if (row := part.manifest.function(item)) is not None}
    for name in keepers.needs:
        needed = contract.assumption(name)
        assert needed is not None and needed.keepers is not None
        others = needed.keepers
        if set(others.classes) != set(keepers.classes):
            yield f"it needs {name}, which is about other classes"
        if missing := set(keepers.established_by) - set(others.established_by):
            yield f"it needs {name}, which is not made true by {names(missing)}"
        if missing := set(others.ended_by) - set(keepers.ended_by):
            yield f"it needs {name}, which ends in {names(missing)} although this fact does not"
        if missing := set(keepers.kept_by) - {*others.kept_by, *others.established_by}:
            yield f"it needs {name}, which is not said to be kept by {names(missing)}"
        if keepers.starts_by is not None and others.starts_by != keepers.starts_by:
            yield (f"it needs {name}, and {keepers.starts_by} creates objects for which this fact is true, but {name} does "
                   "not start with it")
        if missing := set(keepers.contracts) - set(others.contracts):
            yield f"it needs {name}, which is not stated together with {', '.join(sorted(missing))}"
        for part, said in _shared(needed, component, components)[0]:
            where = part.contract.contract_id
            if where == contract.contract_id or where in keepers.contracts or said.keepers is None:
                continue
            for item in said.keepers.ended_by:
                row = part.manifest.function(item)
                if row is None or row.key not in ending:
                    yield (f"it needs {name}, which ends in {row.qualified_name if row is not None else item} of contract "
                           f"{where} although this fact does not")
        for table in contract.assumptions:
            if any(fact.assumption_id in row.keeps and name not in row.keeps for row in table.elsewhere):
                yield (f"it needs {name}, and {table.assumption_id} says that a call to outside code keeps this fact without "
                       f"saying so of {name}")


def _needs_itself(fact: ExternalAssumption, component: Modeled, components: Mapping[str, Modeled]) -> bool:
    """One contract alone is refused when it is loaded. This finds a circle that runs through several."""
    assert fact.keepers is not None
    group = {component.contract.contract_id, *fact.keepers.contracts}
    pending, seen = [(name, fact.assumption_id) for name in group], set()
    while pending:
        contract_id, name = pair = pending.pop()
        found = components.get(contract_id)
        row = found.contract.assumption(name) if found is not None else None
        if found is None or row is None or row.keepers is None or pair in seen:
            continue
        seen.add(pair)
        for function_id in row.keepers.established_by:
            scoped = found.contract.function(function_id)
            for item in sorted({item for row in scoped.required for item in row.assumption_ids}) if scoped else ():
                needed = found.contract.assumption(item)
                if needed is None or needed.keepers is None:
                    continue
                if item == fact.assumption_id and contract_id in group:
                    return True
                pending.extend((other, item) for other in (contract_id, *needed.keepers.contracts))
    return False


def index_facts(rows: Iterable[FactProof], checker: Tool, library_sha256: str | None = None) -> dict[str, FactProof]:
    """The record that stands for each statement. One that proves it wins, because the kernel checked it."""
    standing: dict[str, FactProof] = {}
    for row in rows:
        known = standing.get(row.statement.sha256)
        if known is None or known.problem(checker, library_sha256) is not None:
            standing[row.statement.sha256] = row
    return standing


def relied_assumptions(assumption_ids: Iterable[str], needs: Iterable[FactNeed],
                       contract: ComponentContract) -> tuple[str, ...]:
    """These assumptions and every one that the facts among them rest on, in a proof or for their start."""
    names = {*assumption_ids, *(item for row in needs if row.statement is not None
                                for item in row.statement.assumption_ids)}
    starts = {row.keepers.starts_by for row in contract.assumptions
              if row.assumption_id in names and row.keepers is not None and row.keepers.starts_by is not None}
    return tuple(sorted(names | starts))


def relied_on(relied: Mapping[str, Iterable[str]], components: Mapping[str, Modeled]) -> dict[str, tuple[str, ...]]:
    """What decisions rest on in every contract when these assumptions are relied on in each."""
    asked = {name: tuple(ids) for name, ids in relied.items()}
    return {name: relied_assumptions((*asked.get(name, ()), *row.facts), row.needs, components[name].contract)
            for name, row in facts_needed(asked, components).items()}


def relied_functions(functions: Iterable[str], needs: Iterable[FactNeed]) -> tuple[str, ...]:
    """These modeled functions and every one that the proofs run."""
    return tuple(sorted({*functions, *(item for row in needs if row.statement is not None
                                       for item in row.statement.model_functions)}))


def entry_problems(stated: Iterable[str], template: PropertyTemplate, assumption_ids: Iterable[str],
                   contract: ComponentContract, manifest: ModelManifest, graph: CallGraph,
                   others: Mapping[str, Modeled] = {}) -> tuple[tuple[str, str], ...]:
    """Facts that these functions rely on but that may not hold where another listed function calls them.

    A fact holds between calls, not in the middle of one. If a listed function calls the function of
    the statement while the object is half changed, the statement does not cover that call. For
    undefined behaviour this does no harm: the fact's own proof runs the calling function with
    everything that is modeled with it. That is not so for an ending function, which has no such proof,
    or when the calling function is in another contract that does not model the called one.
    """
    found = []
    targets = [(item, row.key) for item in stated if (row := manifest.function(item)) is not None]
    for name in sorted(set(assumption_ids)):
        fact = contract.assumption(name)
        if fact is None or fact.keepers is None:
            continue
        parts = [(manifest, fact.keepers)]
        parts += [(others[other].manifest, said.keepers) for other in fact.keepers.contracts if other in others
                  and (said := others[other].contract.assumption(name)) is not None and said.keepers is not None]
        for where, keepers in parts:
            proved = () if template is not PropertyTemplate.NO_UNDEFINED_BEHAVIOR else (
                *keepers.established_by, *keepers.kept_by)
            for item in keepers.listed:
                caller = where.function(item)
                if caller is None:
                    continue
                run = {row.key for row in where.closure(item)} if item in proved else set()
                found.extend((name, f"{caller.qualified_name} calls {target} itself, and {name} is not shown to hold at "
                              "that point") for target, key in targets
                             if key != caller.key and key not in run and key in graph.closure(caller.key))
    return tuple(found)


def misfiled_state(function_ids: Iterable[str], contract: ComponentContract,
                   manifest: ModelManifest) -> tuple[tuple[str, str], ...]:
    """Conditions on nothing but what the object or the variables hold that are filed as the caller's duty.

    No caller can see to those by choosing arguments. Other cases need judgement, and the
    independent check asks about each assumption.
    """
    found: dict[str, str] = {}
    for item in function_ids:
        scoped, function = contract.function(item), manifest.function(item)
        if scoped is None or function is None:
            continue
        try:
            scope = scope_with(described_libraries(contract.libraries), tuple(
                (row.name, row.lean_type.removeprefix("CxxModel.").strip()) for row in function.parameters
                if (row.name, row.lean_type) not in (("ext", "Ext"), ("fuel", "Nat"))),
                variables=manifest.nameable(function), functions=manifest.function_names,
                registers=function.registers, named=manifest.variable_sizes)
        except ExpressionError:
            continue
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
                    holder = "the object holds" if parameters_of(state) else "the program's variables hold"
                    found.setdefault(name, f"{row.precondition_id} of {function.qualified_name} requires {show(state)}, "
                                     f"which is what {holder} between calls, not something its caller passes")
    return tuple(sorted(found.items()))


def _conjuncts(term: Term) -> list[Term]:
    return [item for part in term.args for item in _conjuncts(part)] if term.op == "∧" else [term]


def _is_state(term: Term) -> bool:
    rows = list(term.walk())
    named = parameters_of(term)
    return ((named == {"this_"} or not named and bool(variables_of(term) - {ERRNO}))
            and any(row.op == "fact" and row.name in _CONTENT for row in rows))
