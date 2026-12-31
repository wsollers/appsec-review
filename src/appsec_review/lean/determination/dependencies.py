"""What each derived record depends on, and how recorded dependencies compare with current ones."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Fields, plain
from .claims import Claim
from .component import ComponentContract, ExternalAssumption, Program
from .description_tests import DescriptionRecord, checkable_descriptions, description_sha256
from .disagreements import NATIVE_HARNESS, KnownDisagreements
from .facts import (
    NOT_ATTEMPTED,
    ContractNeeds,
    FactNeed,
    FactProof,
    LeftOut,
    Work,
    facts_needed,
    relied_assumptions,
    relied_functions,
)
from .finding_words import FindingWords
from .identity import Dependency, Tool, source_of_unit
from .inventory import CallGraph
from .model import FunctionCorrespondence, ModelDisagreement, ModelManifest, UncaughtException, assumption_index
from .other_builds import OtherBuild, other_builds_at
from .proposition import FrozenProposition, used_assumptions
from .result import BuildDifference, FactUse, RunUse
from .searching import search_sha256
from .statement_check import (
    FINDING,
    StatementCheck,
    assumption_sha256,
    has_known_caller,
    input_limits_sha256,
    kind_sha256,
    kinds_to_check,
    outside_answer_sha256,
    reported_input_sha256,
    reported_inputs,
)
from .tracing import functions_at, why_unclear
from .vocabulary import (
    BuildComparisonResult,
    CheckSubject,
    DependencyChangeKind,
    DependencyKind,
    FailureClass,
    Outcome,
)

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
    ``others`` holds the states of the run's other contracts in the same round, by contract ID. A fact
    that their functions keep as well is proved only with them.
    ``proof_library_sha256`` is the current lemma library. While it is None, a proof that used the
    library doesn't count.
    ``failures`` holds what ``index_failures`` found: every standing answer about the words of a finding.
    ``description_tests`` holds what ``index_tests`` found in the comparisons of all contracts. While it is
    None, nobody looked whether a real call contradicts a description, and no refutation may rest on one.
    ``disagreements`` holds the inputs on which this or an earlier round saw the compiled code do what no run
    of a model did. While it is None, nobody looked, and no refutation may rest on a model.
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
    others: Mapping[str, DecisionState] = field(default_factory=dict, repr=False)
    proof_library_sha256: str | None = None
    failures: Mapping[str, tuple[StatementCheck, ...]] = field(default_factory=dict)
    description_tests: Mapping[str, DescriptionRecord] | None = None
    disagreements: KnownDisagreements | None = None
    _needs: dict[tuple[str, str], Work] = field(
        default_factory=dict, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.contract.contract_id in self.others or any(
                name != row.contract.contract_id for name, row in self.others.items()):
            raise ValueError("others requires the states of the other contracts, by contract ID")

    def check(self, subject: CheckSubject, sha256: str | None) -> StatementCheck | None:
        """The standing answer about exactly this content, if there is one."""
        found = self.checks.get(sha256) if sha256 is not None else None
        return found if found and (found.subject, found.subject_sha256) == (subject, sha256) else None

    def answers(self, subject: CheckSubject, sha256: str | None) -> tuple[StatementCheck, ...]:
        """All standing answers about exactly this content. Only the words of a finding can have several."""
        if subject is CheckSubject.FAILURE_CLASS:
            return self.failures.get(sha256, ()) if sha256 is not None else ()
        found = self.check(subject, sha256)
        return (found,) if found else ()

    def facts_needed(self, assumption_ids: tuple[str, ...]) -> dict[str, ContractNeeds]:
        """What has to be proved for these assumptions, in this contract and in each that shares a fact."""
        name = self.contract.contract_id
        return facts_needed({name: assumption_ids}, {**self.others, name: self}, self._needs)

    def fact_needs(self, assumption_ids: tuple[str, ...]) -> tuple[FactNeed, ...]:
        """The part of ``facts_needed`` that is about this contract's own functions."""
        return self.facts_needed(assumption_ids)[self.contract.contract_id].needs


@dataclass(frozen=True, slots=True)
class Grounds:
    """What a decision about one statement rests on, with the proofs of the facts it relies on.

    ``stated`` are the functions that the statement or one of those proofs is about. ``proved`` are
    the facts with nothing left to prove: not for this contract's functions, not for another contract
    that keeps the same fact, and not for a fact that one of the proofs relies on. ``parts`` holds what
    those other contracts add. ``left_out`` are the members for which a fact needs no proof.
    """

    needs: tuple[FactNeed, ...]
    facts: tuple[FactUse, ...]
    assumption_ids: tuple[str, ...]
    functions: tuple[str, ...]
    stated: tuple[str, ...]
    proved: frozenset[str]
    parts: tuple[Part, ...] = ()
    left_out: tuple[LeftOut, ...] = ()

    @classmethod
    def of(cls, proposition: FrozenProposition, state: DecisionState) -> Grounds:
        needed, own = state.facts_needed(proposition.assumption_ids), state.contract.contract_id
        everyone = {**state.others, own: state}
        states = {name: state if name == own else replace(everyone[name], others={
            other: row for other, row in everyone.items() if other != name},
            description_tests=state.description_tests) for name in needed}
        uses = {name: tuple(_fact_use(row, states[name]) for row in part.needs) for name, part in needed.items()}
        proved = _proved(needed, uses, states)

        def ground(name: str, assumptions: tuple[str, ...], functions: tuple[str, ...], stated: tuple[str, ...],
                   parts: tuple[Part, ...] = ()) -> Grounds:
            facts, needs = needed[name].facts, needed[name].needs
            return cls(needs, uses[name], relied_assumptions((*assumptions, *facts), needs, states[name].contract),
                       relied_functions(functions, needs),
                       tuple(sorted({*stated, *(row.function_id for row in needs if row.function_id)})),
                       frozenset(fact for where, fact in proved if where == name), parts, needed[name].left_out)

        return ground(own, proposition.assumption_ids, proposition.model_functions, proposition.stated_functions,
                      tuple(Part(states[name], needed[name].facts, ground(name, (), (), ()))
                            for name in sorted(needed) if name != own))


@dataclass(frozen=True, slots=True)
class Part:
    """What a decision rests on in another contract, because functions there keep the same facts."""

    state: DecisionState
    facts: tuple[str, ...]
    ground: Grounds


def _proved(needed: Mapping[str, ContractNeeds], uses: Mapping[str, tuple[FactUse, ...]],
            states: Mapping[str, DecisionState]) -> set[tuple[str, str]]:
    """The facts, by contract, that are proved with everything they rest on. One without any proof is not."""
    shared = {(name, fact): {(name, fact), *((other, fact) for other in row.keepers.contracts)}
              for name, part in needed.items() for fact in part.facts
              if (row := states[name].contract.assumption(fact)) is not None and row.keepers is not None}
    broken = {(name, row.fact) for name, rows in uses.items() for row in rows if row.problem is not None}
    attempted = {(name, row.fact) for name, rows in uses.items() for row in rows}
    rests_on = {pair: set(everyone) for pair, everyone in shared.items()}
    for name, part in needed.items():
        for row in part.needs:
            if row.statement is not None:
                rests_on[name, row.fact].update((name, item) for item in row.statement.assumption_ids)
    while more := {pair for pair, needs in rests_on.items() if pair not in broken and not needs.isdisjoint(broken)}:
        broken |= more
    return {pair for pair, everyone in shared.items() if pair not in broken and not everyone.isdisjoint(attempted)}


def _fact_use(need: FactNeed, state: DecisionState) -> FactUse:
    if need.statement is None:
        return FactUse(need.fact, need.function_id, None, need.problem)
    found = state.facts.get(need.statement.ref.sha256)
    if found is None or found.statement != need.statement.ref:
        return FactUse(need.fact, need.function_id, None, NOT_ATTEMPTED)
    return FactUse(need.fact, need.function_id, found.ref, found.problem(state.checker, state.proof_library_sha256))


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


def _callbacks(function_id: str, state: DecisionState) -> Dependency:
    """What pointers in the inputs of a comparison can lead to.

    These are the functions that the contract names, with their code. Where it names none that fits, the inputs use
    functions of the build that have a model. A record does not say whether its inputs had such a pointer, so the
    functions without a model count for every record.
    """
    known = {row.name: row.keys for row in state.manifest.named_functions}
    named = [[name, [[key, state.graph.digest(K.FUNCTION_CLOSURE, key)] for key in known.get(name, ())]]
             for name in state.contract.callback_names(function_id)]
    return Dependency(K.CALLBACKS, function_id, canonical_json_sha256(
        {"named": named, "without_model": sorted(row.key for row in state.manifest.boundary_functions)}))


def correspondence_dependencies(function_id: str, state: DecisionState) -> tuple[Dependency, ...]:
    """For a comparison of the model with the compiled code. What the contract says about outside functions is not
    part of it: ``DescriptionTests`` have the result for each description."""
    row = state.manifest.function(function_id)
    if row is None:
        raise ValueError(f"{function_id} is not in the manifest")
    return _sorted([
        state.graph.dependency(K.FUNCTION_CLOSURE, row.key), Dependency(K.MODEL, function_id, row.model_sha256),
        _tool(K.LEAN_TOOLCHAIN, state.manifest.lean_toolchain),
        Dependency(K.ENVIRONMENT, NATIVE_HARNESS, state.native_environment_sha256),
        _callbacks(function_id, state),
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
         "unclear": why_unclear(place, graph)} for place in claim.locations]))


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
    if why := program_unseen(program, graph):
        return why
    unread = graph.inventory.incomplete_units
    return f"a call in {unread[0].path} would not be seen, because that file was not compiled" if unread else None


def program_unseen(program: Program, graph: CallGraph) -> str | None:
    """Why the analysed build is not known to have this program with all its files, whether they compiled or not."""
    if not program.callers_checked:
        return "its callers were not checked"
    if not any(row.linkage_name == "main" and row.in_target
               and (source_of_unit(row.unit) if row.unit else row.source_path) == program.main_path
               for row in graph.inventory.functions):
        return f"the analysed build has no main function in {program.main_path}"
    return None


def rests_on_callers(proposition: FrozenProposition, ground: Grounds, state: DecisionState) -> bool:
    """Whether another program with the same functions could break what the decision relies on.

    One could also pass the reported input that the callers looked at do not.
    """
    return bool(reported_inputs(proposition, state.contract)) or relies_on_callers(ground, state)


def relies_on_callers(ground: Grounds, state: DecisionState) -> bool:
    known = assumption_index(state.contract, state.manifest)
    return any(known[item].differs_by_program for item in ground.assumption_ids if item in known)


def _caller_coverage(claim: Claim, proposition: FrozenProposition, ground: Grounds,
                     state: DecisionState) -> list[Dependency]:
    if not rests_on_callers(proposition, ground, state):
        return []
    return [Dependency(K.CALLER_COVERAGE, "programs", canonical_json_sha256([
        [row.program_id, row.main_path, callers_unseen(row, state.graph)]
        for row in containing_programs(claim, proposition, state)]))]


def differences_touching(ground: Grounds, state: DecisionState) -> tuple[BuildDifference, ...]:
    """The stated differences to the deployed program that touch code or assumptions of these grounds."""
    paths = {row.source_path for item in ground.functions if (row := state.manifest.function(item))}
    return tuple(row for row in state.contract.differences if row.affects(ground.assumption_ids, paths))


def other_builds_touching(claim: Claim | None, ground: Grounds, state: DecisionState) -> tuple[OtherBuild, ...] | None:
    """What other projects compile at the claimed places or from the functions of these grounds.

    A claimed place can have code of another project where ours has none. None if nothing looked for others.
    """
    rows, functions = state.manifest.other_builds, set(ground.functions)
    if rows is None:
        return None
    here = {id(row) for place in (claim.locations if claim else ()) for row in other_builds_at(place, rows)}
    return tuple(row for row in rows if id(row) in here or not functions.isdisjoint(row.function_ids))


def uncalled_mains(rows: tuple[OtherBuild, ...], state: DecisionState) -> tuple[tuple[str, str | None], ...]:
    """Each project with the same code and a program whose callers nobody looked at, with the file of its ``main``.

    The file is None if the project has no program, so that others may link its code.
    """
    known = {row.main_path for row in state.contract.programs}
    found: dict[tuple[str, str | None], None] = {}
    for row in rows:
        if row.result is BuildComparisonResult.SAME:
            found.update(((row.project, path), None) for path in row.main_paths or (None,) if path not in known)
    return tuple(found)


def _other_build_dependency(claim: Claim | None, ground: Grounds, state: DecisionState) -> Dependency:
    """Without line numbers and reasons, which can change while the code stays the same."""
    rows = other_builds_touching(claim, ground, state)
    return Dependency(K.OTHER_BUILDS, "projects", None if rows is None else canonical_json_sha256(sorted(
        [row.project, row.source_path, row.qualified_name or "", row.result.value, sorted(row.function_ids),
         sorted(row.main_paths)] for row in rows)))


Question = tuple[CheckSubject, str, str | None]


def ground_questions(ground: Grounds, state: DecisionState, setup: tuple[str, ...] = ()) -> tuple[Question, ...]:
    """What the independent check has to answer about the assumptions of one contract."""
    known = assumption_index(state.contract, state.manifest)
    names = (*(item for item in ground.assumption_ids if item not in known or not known[item].searched),
             *(item for item in setup if item not in ground.assumption_ids))
    return (
        *((CheckSubject.ASSUMPTION, item, assumption_sha256(known[item], state.contract, state.others, state.manifest)
           if item in known and known[item].pinned else None) for item in names),
        *((CheckSubject.ASSUMPTION_KIND, row.assumption_id, kind_sha256(row, state.contract) if row.pinned else None)
          for row in kinds_to_check(ground.assumption_ids, state.contract)))


def _words_sha256(claim: Claim, proposition: FrozenProposition, state: DecisionState) -> str | None:
    """The digest of the finding's words, or None if nobody else than the statement's author has read them."""
    failure = proposition.mapping.derived_failure
    if claim.statement is None and failure is None:
        return None
    digest = FindingWords.of(claim, failure).identity_sha256
    return None if any(row.checker.name == proposition.mapping.author.name for row in state.answers(
        CheckSubject.FAILURE_CLASS, digest)) else digest


def reader_classes(claim: Claim, proposition: FrozenProposition,
                   state: DecisionState) -> tuple[FailureClass, ...] | None:
    """The kinds of failure that the second agent reads in the finding, sorted.

    None means that no answer counts: nobody was asked, or the one who answered also wrote the statement.
    An empty tuple is an answer: the agent found no failure in the finding.
    """
    rows = state.answers(CheckSubject.FAILURE_CLASS, _words_sha256(claim, proposition, state))
    return tuple(sorted({kind for row in rows for kind in row.failure_classes})) if rows else None


def questions(claim: Claim, proposition: FrozenProposition, state: DecisionState,
              used: RunUse = RunUse()) -> tuple[Question, ...]:
    """What the independent check has to answer for this decision, with the digest each answer is for.

    Which failures the finding reports is asked exactly when the author of the statement had to name them.
    A native run adds the assumptions it set up itself and what stand-ins answered in it. Its input
    limits are not in this list. Neither are the questions about other contracts, which
    ``ground_questions`` gives for each part of the grounds.
    """
    contract = state.contract
    return (
        (CheckSubject.LEAN_STATEMENT, "statement", proposition.reading_sha256),
        *(((CheckSubject.FAILURE_CLASS, FINDING, _words_sha256(claim, proposition, state)),)
          if proposition.mapping.failure_classes else ()),
        *ground_questions(Grounds.of(proposition, state), state, used.setup),
        *((CheckSubject.REPORTED_INPUT, item, reported_input_sha256(
            proposition, row, contract, state.manifest, state.graph, state.others))
          for item in reported_inputs(proposition, contract) if (row := contract.assumption(item)) is not None),
        *((CheckSubject.OUTSIDE_ANSWER, row.answer_id, outside_answer_sha256(row, state.graph))
          for row in used.scripted))


def _run_dependencies(used: RunUse, proposition: FrozenProposition, state: DecisionState) -> list[Dependency]:
    """What a native run adds: who can reach the function it started at, with what, and who catches its exception."""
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
    if used.thrown_from is not None:
        rows.append(Dependency(K.UNCAUGHT_EXCEPTIONS, used.thrown_from, canonical_json_sha256([
            [program.program_id, program.main_path, None if answer is None else answer.ends_at_once]
            for program, answer in exception_answers(used.thrown_from, state)])))
    return rows


def _fact_dependencies(ground: Grounds) -> list[Dependency]:
    """One row for each fact: everything that has to be proved for it, what came of that, and why the rest needs no proof."""
    rows: dict[str, list[object]] = {}
    for need, use in zip(ground.needs, ground.facts):
        rows.setdefault(need.fact, []).append([
            need.function_id, need.statement.ref.sha256 if need.statement else None,
            use.proof.sha256 if use.proof else None, use.problem])
    for left in ground.left_out:
        rows.setdefault(left.members[0].fact, []).append([
            left.content_sha256, *left.listed, None, *(row.key for row in left.members)])
    return [Dependency(K.FACT_PROOF, name, canonical_json_sha256(found)) for name, found in rows.items()]


def _ground_dependencies(ground: Grounds, state: DecisionState, asked: tuple[Question, ...],
                         tested: bool) -> list[Dependency]:
    rows = _tested_dependencies(ground, state) if tested else []
    for subject, name, digest in asked:
        found = [row.identity_sha256 for row in state.answers(subject, digest)]
        rows.append(Dependency(
            K.STATEMENT_CHECK, name if subject is CheckSubject.LEAN_STATEMENT else f"{subject.value}:{name}",
            canonical_json_sha256(sorted(found)) if len(found) > 1 else found[0] if found else None))
        if subject is CheckSubject.ASSUMPTION:
            rows.append(Dependency(K.ASSUMPTION, name, digest))
    rows.extend(Dependency(K.CORRESPONDENCE, item, record.identity_sha256 if (
        record := state.correspondences.get(item)) else None) for item in ground.functions)
    rows.extend(Dependency(K.ASSUMPTION, row.assumption_id, search_sha256(
        row, state.contract, state.manifest.searches)) for row in searched_for(ground, state))
    return [*rows, *_fact_dependencies(ground), *_exception_dependencies(ground, state)]


def searched_for(ground: Grounds, state: DecisionState) -> tuple[ExternalAssumption, ...]:
    """The conditions used here that a search of the programs answers."""
    known = assumption_index(state.contract, state.manifest)
    return tuple(known[name] for name in ground.assumption_ids if name in known and known[name].searched)


def recorded_calls(ground: Grounds, state: DecisionState) -> tuple[tuple[str, DescriptionRecord | None], ...]:
    """The descriptions used here that real calls can contradict, with what they say. None if nobody looked."""
    described, found = checkable_descriptions(state.contract, state.manifest), state.description_tests
    return tuple((name, None if found is None else found.get(
        description_sha256(described[name], state.contract), DescriptionRecord(name))) for name in ground.assumption_ids
        if name in described)


def contradicted_models(ground: Grounds,
                        state: DecisionState) -> tuple[tuple[str, tuple[ModelDisagreement, ...] | None], ...]:
    """Each modeled function used here, with the inputs that show its model wrong. None if nobody looked."""
    known = state.disagreements
    return tuple((name, None if known is None else known.against(state.manifest.function(name), state.graph))
                 for name in ground.functions)


def _tested_dependencies(ground: Grounds, state: DecisionState) -> list[Dependency]:
    """Whether something real contradicts each description and each model. More of the same doesn't make a decision stale."""
    return [*(Dependency(K.DESCRIPTION_TESTS, name, None if row is None or (row.missing or row.open) and not row.contradictions
                         else canonical_json_sha256(["contradicted", bool(row.contradictions)]))
              for name, row in recorded_calls(ground, state)),
            *(Dependency(K.MODEL_DISAGREEMENT, name, None if found is None else canonical_json_sha256(
                ["contradicted", *sorted({row.kind.value for row in found})]))
              for name, found in contradicted_models(ground, state))]


def leaves_out_exceptions(ground: Grounds, state: DecisionState) -> tuple[str, ...]:
    """The descriptions used here that leave out calls which throw, because the exception ends the program."""
    known = assumption_index(state.contract, state.manifest)
    return tuple(name for name in ground.assumption_ids if name in known and known[name].ends_by_exception)


def exception_answers(name: str, state: DecisionState) -> tuple[tuple[Program, UncaughtException | None], ...]:
    """For each program of the contract, whether an exception from this function ends it. None if nothing says so."""
    found = {row.program_id: row for row in state.manifest.uncaught_exceptions}
    return tuple((row, found[row.program_id].of(name) if row.program_id in found else None)
                 for row in state.contract.programs)


def _exception_dependencies(ground: Grounds, state: DecisionState) -> list[Dependency]:
    """The answers come from code that can lie outside the contract, so nothing else shows that they changed."""
    rows = []
    for name in leaves_out_exceptions(ground, state):
        answers = [(program, found) for program, found in exception_answers(name, state) if found is not None]
        known = bool(answers) and len(answers) == len(state.contract.programs)
        rows.append(Dependency(DependencyKind.UNCAUGHT_EXCEPTIONS, name, canonical_json_sha256(
            [[program.program_id, program.main_path, found.ends_at_once] for program, found in answers])
            if known else None))
    return rows


def _shared_dependency(part: Part, tested: bool) -> Dependency:
    """One row for everything a decision rests on in another contract. Unknown when any of it is."""
    rows = _sorted([*_ground_dependencies(part.ground, part.state, ground_questions(part.ground, part.state), tested),
                    _other_build_dependency(None, part.ground, part.state)])
    return Dependency(K.SHARED_FACTS, part.state.contract.contract_id, None if any(
        row.sha256 is None for row in rows) else canonical_json_sha256(
            [plain(rows), plain(differences_touching(part.ground, part.state))]))


def decision_dependencies(claim: Claim, proposition: FrozenProposition, state: DecisionState,
                          used: RunUse = RunUse(), outcome: Outcome | None = None) -> tuple[Dependency, ...]:
    """Everything a decision rests on. A carried decision needs all of it unchanged.

    A confirmation rests on a failure of the native code, so neither tests of descriptions nor anything
    that is wrong with a model can change it.

    The translator is not listed. What an edit to it can change is here by itself: the models, which
    of the claimed functions have one, and the generated assumptions.
    """
    stated, ground = proposition.stated_functions, Grounds.of(proposition, state)
    tested = outcome is not Outcome.CONFIRMED
    rows = {row.key: row for row in (
        *proposition_dependencies(claim, stated[0], state.contract, state.manifest, state.graph, stated[1:]),
        *evidence_dependencies(proposition, state))
        } if all(state.manifest.function(item) is not None for item in stated) else {}
    extra = _ground_dependencies(ground, state, questions(claim, proposition, state, used), tested)
    extra.extend(_shared_dependency(part, tested) for part in ground.parts)
    extra.extend(_caller_coverage(claim, proposition, ground, state))
    extra.extend((
        _claimed_code(claim, state.manifest, state.graph),
        _other_build_dependency(claim, ground, state),
        _tool(K.SUPPORT_LIBRARY, state.manifest.support_library),
        Dependency(K.SETTINGS, "search", state.settings_sha256),
        *(_code(item, state.manifest, state.graph) for item in stated),
        *_run_dependencies(used, proposition, state),
    ))
    rows.update({row.key: row for row in extra})
    return _sorted(list(rows.values()))
