"""The exact statement to decide, fixed before any proof or counterexample search."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import MODEL_DEPENDENCY_LIMIT, MODEL_LIST_LIMIT, Document, Fields, optional_field, plain, read_lines
from .claims import Claim
from .component import ComponentContract, with_limits
from .identity import Agent, Dependency, DocumentRef, SnapshotRef, read_dependencies, read_ref, read_snapshot
from .model import ModelManifest, assumption_index
from .vocabulary import (
    AssumptionKind,
    DependencyKind,
    FailureClass,
    ModelErrorKind,
    PropertyTemplate,
    RunEnding,
)

FROZEN_PROPOSITION_SCHEMA = "appsec-review/lean-frozen-proposition/1"

_EXPRESSIONS = {
    PropertyTemplate.NO_UNDEFINED_BEHAVIOR: frozenset(),
    PropertyTemplate.POSTCONDITION: frozenset({"ensures"}),
    PropertyTemplate.GUARDED_EFFECT: frozenset({"effect", "guard"}),
    PropertyTemplate.BOUNDED_OUTPUT: frozenset({"measure", "bound"}),
}


@dataclass(frozen=True, slots=True)
class Property:
    """A template and its Lean expressions. Expressions must be decidable so inputs can test them.

    ``may_throw`` accepts an exception that leaves the function as a second way to end properly, as
    in code that rejects bad input by throwing. Without it an exception makes the statement false.

    ``may_abort`` accepts that the whole program stops, as at a failed assertion that the analysed
    build contains. A proof then says that the claimed failure cannot happen, but the program may
    stop, which can itself be a denial of service. Without it a stop makes the statement false.
    """

    template: PropertyTemplate
    ensures: str | None = None
    effect: str | None = None
    guard: str | None = None
    measure: str | None = None
    bound: str | None = None
    may_throw: bool = False
    may_abort: bool = False

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Property:
        read = Fields(raw, where)
        names = ("ensures", "effect", "guard", "measure", "bound")
        result = cls(read.enum("template", PropertyTemplate),
                     may_throw=read.optional("may_throw", read.boolean) or False,
                     may_abort=read.optional("may_abort", read.boolean) or False,
                     **{name: read.optional(name, read.text) for name in names})
        read.done()
        given = {name for name in names if getattr(result, name) is not None}
        if given != _EXPRESSIONS[result.template]:
            raise ValueError(f"{where} template {result.template.value} requires exactly "
                             f"{sorted(_EXPRESSIONS[result.template])}")
        return result


#: The longest text of a statement or of one of its modules.
LONGEST = 200_000


@dataclass(frozen=True, slots=True)
class StatementModule:
    """A module that code printed for statements, such as the words for the objects of a library."""

    name: str
    source: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> StatementModule:
        read = Fields(raw, where)
        result = cls(read.lean_name("name"), read.text("source", LONGEST))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class LeanStatement:
    """The rendered ``def <constant> : Prop``. The theorem's type must be this constant.

    ``modules`` are the ones it needs that belong neither to a model nor to the models' support library.
    """

    module: str
    constant: str
    imports: tuple[str, ...]
    source: str
    modules: tuple[StatementModule, ...] = optional_field(())

    @property
    def sources(self) -> dict[str, str]:
        """The text of the statement and of its own modules, by module name."""
        return {**{row.name: row.source for row in self.modules}, self.module: self.source}

    def sha256_with(self, support_library_sha256: str) -> str:
        """What a proof is recorded for when the statement is about no model. The digest covers the support library,
        because the text says something else with another one, and there is no manifest that names it."""
        return canonical_json_sha256({"statement": plain(self), "support_library_sha256": support_library_sha256})

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LeanStatement:
        read = Fields(raw, where)
        result = cls(read.lean_name("module"), read.lean_name("constant"),
                     read.scalars("imports", "lean_name", limit=64, minimum=1), read.text("source", LONGEST),
                     read.optional("modules", lambda name: read.items(name, StatementModule.from_mapping, limit=64)) or ())
        read.done()
        if len(result.sources) != len(result.modules) + 1:
            raise ValueError(f"{where} has two modules of the same name")
        return result


@dataclass(frozen=True, slots=True)
class ClaimMapping:
    """Who chose this statement for this claim, and why. The independent check is told neither.

    ``derived_failure`` is the specific failure chosen when the claim did not state one. A
    decision then answers that failure only, not whatever else the lead may point to.

    ``failure_classes`` are the kinds of failure that the author reads in the finding, where its rule and
    CWE do not say. A second agent names them as well, without seeing these.
    """

    author: Agent
    rationale: str
    derived_failure: str | None
    failure_classes: tuple[FailureClass, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ClaimMapping:
        read = Fields(raw, where)
        result = cls(Agent.from_mapping(read.take("author"), f"{where}.author"), read.text("rationale"),
                     read.optional("derived_failure", read.text),
                     read.optional("failure_classes", lambda name: read.enums(name, FailureClass)) or ())
        read.done()
        if not result.author.known:
            raise ValueError(f"{where}.author must name the model that wrote the statement")
        if result.failure_classes != tuple(sorted(result.failure_classes)):
            raise ValueError(f"{where}.failure_classes must be sorted")
        return result


@dataclass(frozen=True, slots=True)
class FrozenProposition(Document):
    """``for every input the contract allows, the model returns normally and the property holds``.

    A property with ``may_throw`` accepts an exception as well as a normal return, and one with
    ``may_abort`` accepts that the program stops.

    Every template is false when the model reports undefined behaviour or stops at a limit, so an
    earlier fault can never make a later property hold vacuously.

    ``reading`` is the statement in words, worked out by code from its parts. The checking agent is
    shown exactly this text.

    A function in a header is compiled once for each file that uses it. ``other_versions`` names the
    compiled versions besides ``function_id`` that the statement also covers. It says the same of each
    and is true only when it holds for all of them.

    ``claimed_error_kinds`` and ``claimed_endings`` say what the claim reports: a fault of the model, or
    another way for a call to end than by returning. Only a failure that is in one of them is the claimed one.
    """

    SCHEMA: ClassVar[str] = FROZEN_PROPOSITION_SCHEMA

    proposition_id: str
    claim: DocumentRef
    snapshot: SnapshotRef
    contract: DocumentRef
    model: DocumentRef
    function_id: str
    model_functions: tuple[str, ...]
    property: Property
    claimed_error_kinds: tuple[ModelErrorKind, ...]
    precondition_ids: tuple[str, ...]
    assumption_ids: tuple[str, ...]
    disputed_assumption_ids: tuple[str, ...]
    statement: LeanStatement
    reading: tuple[str, ...]
    mapping: ClaimMapping
    depends_on: tuple[Dependency, ...]
    other_versions: tuple[str, ...] = ()
    claimed_endings: tuple[RunEnding, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> FrozenProposition:
        read = Fields(raw, "proposition")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("proposition_id"), read_ref(read, "claim"), read_snapshot(read),
            read_ref(read, "contract"), read_ref(read, "model"), read.identifier("function_id"),
            read.scalars("model_functions", "identifier", limit=100_000, minimum=1),
            Property.from_mapping(read.take("property"), "proposition.property"),
            read.enums("claimed_error_kinds", ModelErrorKind),
            read.scalars("precondition_ids", "identifier"),
            read.scalars("assumption_ids", "identifier", limit=MODEL_LIST_LIMIT),
            read.scalars("disputed_assumption_ids", "identifier", limit=MODEL_LIST_LIMIT),
            LeanStatement.from_mapping(read.take("statement"), "proposition.statement"),
            read_lines(read, "reading", 1, limit=MODEL_LIST_LIMIT),
            ClaimMapping.from_mapping(read.take("mapping"), "proposition.mapping"),
            read_dependencies(read, "depends_on", 1, limit=MODEL_DEPENDENCY_LIMIT),
            read.scalars("other_versions", "identifier"),
            read.optional("claimed_endings", lambda name: read.enums(name, RunEnding)) or (),
        )
        read.done()
        if result.function_id in result.other_versions or not set(result.stated_functions) <= set(result.model_functions):
            raise ValueError("proposition.model_functions must include its own function, and each version of it once")
        if not set(result.disputed_assumption_ids) <= set(result.assumption_ids):
            raise ValueError("proposition disputes an assumption it does not use")
        code = [row.sha256 for row in result.depends_on if row.kind is DependencyKind.FUNCTION_CLOSURE]
        if None in code or len(code) != len(result.stated_functions):
            raise ValueError("proposition.depends_on must record the code of each version of its function once")
        return result

    @property
    def stated_functions(self) -> tuple[str, ...]:
        """Every compiled version of the function that the statement covers."""
        return (self.function_id, *self.other_versions)

    @property
    def statement_sha256(self) -> str:
        """The question alone. A code variant is tested against exactly this statement."""
        return canonical_json_sha256({"property": plain(self.property), "statement": plain(self.statement)})

    @property
    def mapping_sha256(self) -> str:
        """This question, for this claim, about this function."""
        endings = {"claimed_endings": sorted(self.claimed_endings)} if self.claimed_endings else {}
        return canonical_json_sha256({
            "claim_sha256": self.claim.sha256, "functions": list(self.stated_functions),
            "statement_sha256": self.statement_sha256, "derived_failure": self.mapping.derived_failure,
            "claimed_error_kinds": sorted(self.claimed_error_kinds),
            "disputed_assumption_ids": sorted(self.disputed_assumption_ids), **endings,
        })

    @property
    def reading_sha256(self) -> str:
        """What the independent check answers for: this statement of the claim, this code, its conditions.

        The model is left out, so regenerating it does not need the same question asked again.
        """
        kinds = (DependencyKind.CONTRACT_FUNCTION, DependencyKind.FUNCTION_CLOSURE, DependencyKind.ASSUMPTION_TEXT)
        return canonical_json_sha256({
            "mapping_sha256": self.mapping_sha256,
            "reading": list(self.reading),
            "code": [plain(row) for row in self.depends_on if row.kind in kinds],
        })

    @property
    def ref(self) -> DocumentRef:
        """The frozen identity. Evidence is accepted only when it names this digest."""
        return DocumentRef.of(self.proposition_id, self)


def used_assumptions(function_id: str, contract: ComponentContract, manifest: ModelManifest,
                     other_versions: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Every assumption a statement about this function, and these versions of it, relies on.

    That is what the preconditions it may assume name, what the functions it can run name, and every
    ambient assumption of the contract, because those have no formal use to look for. Only what a
    description of outside code takes for granted counts just for those that use the description. A
    generated assumption counts only for the functions that name it. One about other threads already
    covers everything its function calls, so those of the callees are left out. If a call changes memory
    elsewhere, the facts that it keeps there count too, because a statement uses them after the call.
    """
    used = set(contract.always_used)
    threads = {row.assumption_id for row in manifest.generated_assumptions if row.kind is AssumptionKind.CONCURRENCY}
    for stated in (function_id, *other_versions):
        scoped = contract.function(stated)
        used |= {item for row in (scoped.required if scoped else ()) for item in row.assumption_ids}
        used |= {item for row in manifest.closure(stated) for item in row.assumption_ids
                 if row.function_id == stated or item not in threads}
    known = assumption_index(contract, manifest)
    named = with_limits(used, known)
    rows = (known[item].elsewhere_for(stated) for item in named if item in known for stated in (function_id, *other_versions))
    return tuple(sorted(named.union(*(row.keeps for row in rows if row is not None))))


def check_proposition(proposition: FrozenProposition, claim: Claim, contract: ComponentContract,
                      manifest: ModelManifest) -> tuple[str, ...]:
    """Problems that stop a frozen proposition from answering its claim in its own snapshot."""
    problems = []
    if proposition.claim != claim.ref:
        problems.append("proposition was frozen for a different claim")
    if proposition.contract != contract.ref or proposition.model != manifest.ref:
        problems.append("proposition was frozen for a different contract or model")
    if claim.snapshot is None or not proposition.snapshot.same_source(claim.snapshot):
        problems.append("proposition and claim name different snapshots")
    if not proposition.snapshot.same_source(contract.snapshot):
        problems.append("proposition and contract name different snapshots")
    if (claim.statement is None) != (proposition.mapping.derived_failure is not None):
        problems.append("proposition requires derived_failure exactly when the claim states no failure")
    return (*problems, *check_coverage(proposition, contract, manifest))


def check_coverage(proposition: FrozenProposition, contract: ComponentContract,
                   manifest: ModelManifest) -> tuple[str, ...]:
    """Problems with what a proposition assumes and covers, whichever snapshot it was frozen in."""
    problems = []
    needs, called, places = set(), set(), set()
    for stated in proposition.stated_functions:
        scoped, modeled = contract.function(stated), manifest.function(stated)
        if scoped is None or modeled is None or not modeled.modeled:
            return (*problems, "proposition function is not in scope and modeled")
        needs |= {row.precondition_id for row in scoped.required}
        called |= {row.function_id for row in manifest.closure(stated)}
        places.add((modeled.source_path, modeled.start_line, modeled.end_line))
        if any(row.lean_expr is None for row in scoped.required):
            problems.append("a precondition has no formal expression")
    if len(places) != 1:
        problems.append("proposition covers functions that are not versions of one source function")
    if set(proposition.precondition_ids) != needs:
        problems.append("proposition must use exactly the preconditions that the contract lets a proof assume")
    if set(proposition.model_functions) != called:
        problems.append("proposition must list exactly the function's modeled call tree")
    missing = {*used_assumptions(proposition.function_id, contract, manifest, proposition.other_versions)} - {
        *proposition.assumption_ids}
    problems.extend(f"proposition omits assumption {item}" for item in sorted(missing))
    known = assumption_index(contract, manifest)
    problems.extend(f"proposition names unknown assumption {item}"
                    for item in proposition.assumption_ids if item not in known)
    return tuple(problems)
