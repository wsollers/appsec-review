"""What each derived record depends on, and how recorded dependencies compare with current ones."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Fields
from .claims import Claim
from .component import ComponentContract, Program
from .facts import NOT_ATTEMPTED, FactNeed, FactProof, fact_needs, relied_assumptions, relied_functions
from .identity import Dependency, Tool
from .inventory import CallGraph
from .model import FunctionCorrespondence, ModelManifest, assumption_index
from .proposition import FrozenProposition, used_assumptions
from .result import FactUse, RunUse
from .statement_check import (
    StatementCheck,
    has_known_caller,
    input_limits_sha256,
    kind_sha256,
    kinds_to_check,
)
from .tracing import functions_at, may_be_generated
from .vocabulary import CheckSubject, DependencyChangeKind, DependencyKind

K = DependencyKind
NO_KNOWN_CALLER = canonical_json_sha256("no known caller")


@dataclass(frozen=True, slots=True)
class DependencyChange:
    kind: DependencyKind
    subject: str
    change: DependencyChangeKind
    previous_sha256: str | None
    current_sha256: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> DependencyChange:
        read = Fields(raw, where)
        result = cls(read.enum("kind", DependencyKind), read.text("subject", 5000),
                     read.enum("change", DependencyChangeKind), read.optional("previous_sha256", read.sha256),
                     read.optional("current_sha256", read.sha256))
        read.done()
        return result


def compare_dependencies(recorded: tuple[Dependency, ...],
                         current: tuple[Dependency, ...]) -> tuple[DependencyChange, ...]:
    """Every difference, treating a digest that could not be measured as a difference."""
    before, after = {row.key: row for row in recorded}, {row.key: row for row in current}
    changes = []
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        row = new or old
        assert row is not None
        old_sha, new_sha = old.sha256 if old else None, new.sha256 if new else None
        if old is None:
            change = DependencyChangeKind.ADDED
        elif new is None:
            change = DependencyChangeKind.REMOVED
        elif old_sha is None or new_sha is None:
            change = DependencyChangeKind.UNKNOWN
        elif old_sha != new_sha:
            change = DependencyChangeKind.CHANGED
        else:
            continue
        changes.append(DependencyChange(row.kind, row.subject, change, old_sha, new_sha))
    return tuple(changes)


@dataclass(frozen=True, slots=True)
class DecisionState:
    """Everything current in one round that a decision can rest on.

    ``checks`` holds the standing answers from ``index_checks``. A missing one counts as not yes.
    ``facts`` holds what ``index_facts`` found for each statement about a fact, by its digest.
    """

    contract: ComponentContract
    manifest: ModelManifest
    graph: CallGraph
    correspondences: Mapping[str, FunctionCorrespondence]
    checker: Tool
    settings_sha256: str
    native_environment_sha256: str
    checks: Mapping[str, StatementCheck] = field(default_factory=dict)
    facts: Mapping[str, FactProof] = field(default_factory=dict)
    _needs: dict[tuple[str, ...], tuple[FactNeed, ...]] = field(
        default_factory=dict, init=False, repr=False, compare=False)

    def check(self, subject: CheckSubject, sha256: str | None) -> StatementCheck | None:
        """The standing answer about exactly this content, if there is one."""
        found = self.checks.get(sha256) if sha256 is not None else None
        return found if found and (found.subject, found.subject_sha256) == (subject, sha256) else None

    def fact_needs(self, assumption_ids: tuple[str, ...]) -> tuple[FactNeed, ...]:
        """What has to be proved for these assumptions. Kept, because it renders every statement."""
        facts = tuple(sorted({item for item in assumption_ids
                              if (row := self.contract.assumption(item)) is not None and row.internal}))
        if facts not in self._needs:
            self._needs[facts] = fact_needs(facts, self.contract, self.manifest, self.graph)
        return self._needs[facts]


@dataclass(frozen=True, slots=True)
class Grounds:
    """What a decision about one statement rests on, with the proofs of the facts it relies on.

    ``stated`` are the functions that the statement or one of those proofs is about.
    """

    needs: tuple[FactNeed, ...]
    facts: tuple[FactUse, ...]
    assumption_ids: tuple[str, ...]
    functions: tuple[str, ...]
    stated: tuple[str, ...]

    @classmethod
    def of(cls, proposition: FrozenProposition, state: DecisionState) -> Grounds:
        needs = state.fact_needs(proposition.assumption_ids)
        return cls(needs, tuple(_fact_use(row, state) for row in needs),
                   relied_assumptions(proposition.assumption_ids, needs),
                   relied_functions(proposition.model_functions, needs),
                   tuple(sorted({*proposition.stated_functions, *(row.function_id for row in needs if row.function_id)})))

    @property
    def unproved(self) -> frozenset[str]:
        """Facts that are not proved, also because a proof relies on a fact that is not."""
        broken = {row.fact for row in self.facts if row.problem is not None}
        while more := {row.fact for row in self.needs if row.fact not in broken and row.statement is not None
                       and not broken.isdisjoint(row.statement.assumption_ids)}:
            broken |= more
        return frozenset(broken)


def _fact_use(need: FactNeed, state: DecisionState) -> FactUse:
    if need.statement is None:
        return FactUse(need.fact, need.function_id, None, need.problem)
    found = state.facts.get(need.statement.ref.sha256)
    if found is None or found.statement != need.statement.ref:
        return FactUse(need.fact, need.function_id, None, NOT_ATTEMPTED)
    return FactUse(need.fact, need.function_id, found.ref, found.problem(state.checker))


def _tool(kind: DependencyKind, tool: Tool) -> Dependency:
    return Dependency(kind, tool.name, tool.sha256)


def _sorted(rows: list[Dependency]) -> tuple[Dependency, ...]:
    return tuple(sorted(rows, key=lambda row: row.key))


def model_dependencies(key: str, assumption_ids: tuple[str, ...], contract: ComponentContract, graph: CallGraph,
                       translator: Tool, support_library: Tool) -> tuple[Dependency, ...]:
    """For a generated function. Only contract assumptions appear; generated ones follow the translator."""
    rows = [graph.dependency(K.FUNCTION_CLOSURE, key), _tool(K.TRANSLATOR, translator),
            _tool(K.SUPPORT_LIBRARY, support_library)]
    for item in assumption_ids:
        found = contract.assumption(item)
        if found is not None:
            rows.append(Dependency(K.ASSUMPTION_TEXT, item, found.text_sha256))
    return _sorted(rows)


def correspondence_dependencies(function_id: str, state: DecisionState) -> tuple[Dependency, ...]:
    row = state.manifest.function(function_id)
    if row is None:
        raise ValueError(f"{function_id} is not in the manifest")
    return _sorted([
        state.graph.dependency(K.FUNCTION_CLOSURE, row.key), Dependency(K.MODEL, function_id, row.model_sha256),
        _tool(K.LEAN_TOOLCHAIN, state.manifest.lean_toolchain),
        Dependency(K.ENVIRONMENT, "native-harness", state.native_environment_sha256),
    ])


def _code(function_id: str, manifest: ModelManifest, graph: CallGraph) -> Dependency:
    row = manifest.function(function_id)
    return (Dependency(K.FUNCTION_CLOSURE, function_id, None) if row is None
            else graph.dependency(K.FUNCTION_CLOSURE, row.key))


def proposition_dependencies(claim: Claim, function_id: str, contract: ComponentContract, manifest: ModelManifest,
                             graph: CallGraph, other_versions: tuple[str, ...] = ()) -> tuple[Dependency, ...]:
    known, stated = assumption_index(contract, manifest), (function_id, *other_versions)
    rows = [Dependency(K.CLAIM, "claim", claim.content_sha256)]
    for item in stated:
        scoped = contract.function(item)
        rows += [Dependency(K.CONTRACT_FUNCTION, item, scoped.content_sha256 if scoped else None),
                 _code(item, manifest, graph)]
    rows.extend(Dependency(K.ASSUMPTION_TEXT, item, known[item].text_sha256 if item in known else None)
                for item in used_assumptions(function_id, contract, manifest, other_versions))
    rows.extend(Dependency(K.MODEL, row.function_id, row.model_sha256)
                for item in stated for row in manifest.closure(item))
    return _sorted(list({row.key: row for row in rows}.values()))


def evidence_dependencies(proposition: FrozenProposition, state: DecisionState) -> tuple[Dependency, ...]:
    """For a proof or counterexample. A new claim that freezes to the same statement can reuse it."""
    rows = [Dependency(K.STATEMENT, "statement", proposition.statement_sha256),
            _tool(K.LEAN_TOOLCHAIN, state.manifest.lean_toolchain), _tool(K.CHECKER, state.checker)]
    for item in proposition.model_functions:
        found = state.manifest.function(item)
        rows.append(Dependency(K.MODEL, item, found.model_sha256 if found else None))
    return _sorted(rows)


def _claimed_code(claim: Claim, manifest: ModelManifest, graph: CallGraph) -> Dependency:
    """Which compiled functions are at the claim's places and which of them are modeled, without line numbers."""
    modeled = {row.key for row in manifest.functions if row.modeled}
    return Dependency(K.CLAIMED_CODE, "claim", canonical_json_sha256([
        {"functions": [[key, key in modeled] for key in sorted(functions_at(place, graph))],
         "generated": may_be_generated(place, graph)} for place in claim.locations]))


def containing_programs(claim: Claim, proposition: FrozenProposition, state: DecisionState) -> tuple[Program, ...]:
    """The programs of the contract that contain the claimed code or a function the statement is about.

    The contract cannot say which programs contain a function outside it, so for one every program counts.
    """
    here = {key for place in claim.locations for key in functions_at(place, state.graph)}
    names = {*proposition.stated_functions,
             *(row.function_id for row in state.manifest.functions if row.key in here)}
    outside = any(state.contract.function(item) is None for item in names)
    return tuple(row for row in state.contract.programs
                 if outside or row.function_ids is None or not names.isdisjoint(row.function_ids))


def callers_unseen(program: Program, graph: CallGraph) -> str | None:
    """Why the analysed build does not show everything in this program that calls the component."""
    if not program.callers_checked:
        return "its callers were not checked"
    if not any(row.linkage_name == "main" and row.in_target and row.source_path == program.main_path
               for row in graph.inventory.functions):
        return f"the analysed build has no main function in {program.main_path}"
    return None


def rests_on_callers(ground: Grounds, state: DecisionState) -> bool:
    """Whether the decision relies on something that another program with the same functions could break."""
    known = assumption_index(state.contract, state.manifest)
    return any(known[item].differs_by_program for item in ground.assumption_ids if item in known)


def _caller_coverage(claim: Claim, proposition: FrozenProposition, ground: Grounds,
                     state: DecisionState) -> list[Dependency]:
    if not rests_on_callers(ground, state):
        return []
    return [Dependency(K.CALLER_COVERAGE, "programs", canonical_json_sha256([
        [row.program_id, row.main_path, callers_unseen(row, state.graph)]
        for row in containing_programs(claim, proposition, state)]))]


def questions(proposition: FrozenProposition, state: DecisionState,
              used: RunUse = RunUse()) -> tuple[tuple[CheckSubject, str, str | None], ...]:
    """What the independent check has to answer for this decision, with the digest each answer is for.

    A native run adds the assumptions it set up itself and what stand-ins answered in it. Its input
    limits are not in this list.
    """
    known, ground = assumption_index(state.contract, state.manifest), Grounds.of(proposition, state)
    names = (*ground.assumption_ids, *(item for item in used.setup if item not in ground.assumption_ids))
    return (
        (CheckSubject.LEAN_STATEMENT, "statement", proposition.reading_sha256),
        *((CheckSubject.ASSUMPTION, item, known[item].content_sha256
           if item in known and known[item].pinned else None) for item in names),
        *((CheckSubject.ASSUMPTION_KIND, row.assumption_id, kind_sha256(row, state.contract) if row.pinned else None)
          for row in kinds_to_check(ground.assumption_ids, state.contract)),
        *((CheckSubject.OUTSIDE_ANSWER, row.answer_id, row.content_sha256) for row in used.scripted))


def _run_dependencies(used: RunUse, proposition: FrozenProposition, state: DecisionState) -> list[Dependency]:
    """What a native run adds: who can reach the function it started at, and with what."""
    manifest, graph = state.manifest, state.graph

    def callers(item: str) -> Dependency:
        row = manifest.function(item)
        return (graph.dependency(K.TRANSITIVE_CALLERS, row.key) if row and row.key in graph.rows
                else Dependency(K.TRANSITIVE_CALLERS, item, None))

    rows = []
    if used.program:
        rows += [graph.dependency(K.PROGRAM, "program"), *map(callers, proposition.stated_functions)]
    if used.entry is not None:
        scoped = state.contract.function(used.entry)
        found = state.check(CheckSubject.INPUT_LIMITS, input_limits_sha256(
            used.entry, state.contract, manifest, graph))
        known = has_known_caller(used.entry, state.contract, manifest, graph)
        rows += [Dependency(K.CONTRACT_FUNCTION, used.entry, scoped.content_sha256 if scoped else None),
                 _code(used.entry, manifest, graph), callers(used.entry),
                 Dependency(K.STATEMENT_CHECK, f"input_limits:{used.entry}",
                            NO_KNOWN_CALLER if not known else found.identity_sha256 if found else None)]
    return rows


def _fact_dependencies(ground: Grounds) -> list[Dependency]:
    """One row for each fact: everything that has to be proved for it, and what came of that."""
    rows: dict[str, list[object]] = {}
    for need, use in zip(ground.needs, ground.facts):
        rows.setdefault(need.fact, []).append([
            need.function_id, need.statement.ref.sha256 if need.statement else None,
            use.proof.sha256 if use.proof else None, use.problem])
    return [Dependency(K.FACT_PROOF, name, canonical_json_sha256(found)) for name, found in rows.items()]


def decision_dependencies(claim: Claim, proposition: FrozenProposition, state: DecisionState,
                          used: RunUse = RunUse()) -> tuple[Dependency, ...]:
    """Everything a decision rests on. A carried decision needs all of it unchanged.

    The translator is not listed. What an edit to it can change is here by itself: the models, which
    of the claimed functions have one, and the generated assumptions.
    """
    stated, ground = proposition.stated_functions, Grounds.of(proposition, state)
    rows = {row.key: row for row in (
        *proposition_dependencies(claim, stated[0], state.contract, state.manifest, state.graph, stated[1:]),
        *evidence_dependencies(proposition, state))
        } if all(state.manifest.function(item) is not None for item in stated) else {}
    extra = []
    for subject, name, digest in questions(proposition, state, used):
        found = state.check(subject, digest)
        extra.append(Dependency(
            K.STATEMENT_CHECK, name if subject is CheckSubject.LEAN_STATEMENT else f"{subject.value}:{name}",
            found.identity_sha256 if found else None))
        if subject is CheckSubject.ASSUMPTION:
            extra.append(Dependency(K.ASSUMPTION, name, digest))
    extra.extend(Dependency(K.CORRESPONDENCE, item, record.identity_sha256 if (
        record := state.correspondences.get(item)) else None) for item in ground.functions)
    extra.extend(_fact_dependencies(ground))
    extra.extend(_caller_coverage(claim, proposition, ground, state))
    extra.extend((
        _claimed_code(claim, state.manifest, state.graph),
        _tool(K.SUPPORT_LIBRARY, state.manifest.support_library),
        Dependency(K.SETTINGS, "search", state.settings_sha256),
        *(_code(item, state.manifest, state.graph) for item in stated),
        *_run_dependencies(used, proposition, state),
    ))
    rows.update({row.key: row for row in extra})
    return _sorted(list(rows.values()))
