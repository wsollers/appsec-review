"""A small synthetic target that every determination record can be built for.

``parse`` calls ``read_u16`` and is called by ``serve``. ``Target`` holds one snapshot of it, so a
test changes a function and rebuilds the records that follow from it.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property
import hashlib
import json
from pathlib import Path
from typing import Any, TypeVar

from appsec_review.lean.contracts import validate_lean_document
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination._fields import Document
from appsec_review.lean.determination.acceptance import (
    code_removed,
    derived,
    result_id,
)
from appsec_review.lean.determination.bundle import RoundBundle, SavedPart, complete_bundle
from appsec_review.lean.determination.claims import (
    Claim,
    ClaimSet,
    ClaimSource,
    HistoryLead,
    PropertyHint,
)
from appsec_review.lean.determination.component import (
    BuildDifference,
    ComponentContract,
    ContractFunction,
    ExternalAssumption,
    FactKeepers,
    OutsideInterface,
    Precondition,
    Program,
)
from appsec_review.lean.determination.dependencies import (
    DecisionState,
    Grounds,
    Part,
    compare_dependencies,
    correspondence_dependencies,
    model_dependencies,
    proposition_dependencies,
)
from appsec_review.lean.determination.description_tests import (
    ComparedPart,
    basis_of,
    checkable_descriptions,
    index_tests,
    needed,
    tests_id,
)
from appsec_review.lean.determination.disagreements import KnownDisagreements, model_disagreement
from appsec_review.lean.determination.facts import FactProof, FactStatement, fact_needs, index_facts
from appsec_review.lean.determination.identity import (
    Agent,
    Cost,
    Dependency,
    DocumentRef,
    FileRef,
    NamedValue,
    SnapshotRef,
    SourceLocation,
    Tool,
)
from appsec_review.lean.determination.inventory import (
    CallGraph,
    FunctionFingerprint,
    IncompleteUnit,
    SnapshotInventory,
)
from appsec_review.lean.determination.libraries import InspectedUse, UnusedName
from appsec_review.lean.determination.model import (
    AgreedErrors,
    BoundaryBody,
    BoundaryFunction,
    ComparedPlaces,
    Contradiction,
    Coverage,
    DescriptionBasis,
    DescriptionTests,
    FunctionCorrespondence,
    LeanModule,
    ModelBuild,
    ModelDisagreement,
    ModelFunction,
    ModelManifest,
    ModelVariable,
    ModelParameter,
    NamedFunction,
    NativeBuild,
    ProgramExceptions,
    ReturnReason,
    TestedEvidence,
    TranslationUnit,
    UncaughtException,
    UncaughtReason,
    UncheckedLimit,
    WrittenAt,
    assumption_index,
)
from appsec_review.lean.determination.object_access import AccessWay, FactAccess, FoundObject, FunctionAccess, ObjectKind
from appsec_review.lean.determination.other_builds import OtherBuild
from appsec_review.lean.determination.proposition import (
    ClaimMapping,
    FrozenProposition,
    Property,
    used_assumptions,
)
from appsec_review.lean.determination.render import describe, read_question, render_statement
from appsec_review.lean.determination.result import (
    Counterexample,
    DeterminationResult,
    EarlierDecision,
    NativeReproduction,
    ProofEvidence,
    ProofPart,
    RunUse,
    SatisfiabilityCheck,
    SensitivityCheck,
)
from appsec_review.lean.determination.reuse import follow_on
from appsec_review.lean.determination.rounds import (
    ClaimMove,
    MaintenanceRound,
    RefutationCount,
    RoundItem,
    count_items,
    total_cost,
)
from appsec_review.lean.determination.searching import NameUse, ProgramSearch
from appsec_review.lean.determination.statement_check import (
    CheckTask,
    ConditionText,
    Excerpt,
    FindingText,
    HarnessReading,
    StatementCheck,
    StatementCheckRequest,
    assumption_task,
    kind_task,
    kinds_to_check,
    has_known_caller,
    index_checks,
    input_limits_task,
    reported_input_sha256,
    reported_inputs,
    statement_task,
)
from appsec_review.lean.determination.tracing import follow_claim, removal_evidence

ROOT = Path(__file__).resolve().parents[3]
PATH = "src/packet.cpp"
D = TypeVar("D", bound=Document)
YES = V.CheckAnswer.YES
EXCERPT = Excerpt(PATH, 11, 20, "u16 parse(const u8 *p, size_t n);")


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def tool(name: str, version: str = "1") -> Tool:
    return Tool(name, version, sha(f"{name} {version}"))


def closed(document: D) -> D:
    """The document as a consumer reads it back, checked against its schema and its own rules."""
    raw = json.loads(json.dumps(document.to_dict()))
    schema = document.SCHEMA.split("/")[1] + ".schema.json"
    assert validate_lean_document(schema, raw, ROOT) == []
    read = type(document).from_mapping(raw)
    assert read.to_dict() == raw
    return read


def snapshot(name: str) -> SnapshotRef:
    return SnapshotRef("demo", name, "sha256-tree", sha(name), None)


def function(name: str, start: int, body: str, callees: tuple[str, ...] = (), **changes: Any) -> FunctionFingerprint:
    row = FunctionFingerprint(name, None, name, PATH, start, start + 9, False, None, sha(f"body {body}"), sha("types"),
                              sha("flags"), sha(f"text {body}"), callees, (), False, False)
    return replace(row, **changes)


def agent(name: str, model: str = "model-a", prompt: str = "prompt") -> Agent:
    return Agent(V.AuthorKind.MODEL, name, "claude-cli", model, sha(prompt))


AUTHOR, CHECKER = agent("statement-author"), agent("statement-checker", "model-b")
FUNCTIONS = (function("read_u16", 1, "read"), function("parse", 11, "parse", ("read_u16",)),
             function("serve", 21, "serve", ("parse",)))
MAIN = function("main", 201, "main", source_text_sha256=None)
CLAIM_PLACE = SourceLocation(PATH, 14, None, None, "parse", sha("line"))
BUFFER = (function("buffer_new", 31, "new", qualified_name="net::Buffer::Buffer"),
          function("buffer_add", 41, "add", qualified_name="net::Buffer::add"),
          function("buffer_free", 51, "free", qualified_name="net::Buffer::~Buffer"))
FACT = ExternalAssumption(
    "buffer-count", V.AssumptionKind.DATA_INVARIANT, "A buffer never counts more than four packets.",
    V.Guarantor.COMPONENT_OWNER, "net::Buffer", V.FormalRole.HYPOTHESIS, "u32(p) ≤ 4", V.AuthorKind.HUMAN, (), (),
    FactKeepers(("net::Buffer",), ("buffer_new",), ("buffer_add", "parse"), ("buffer_free",)))
RECV = ExternalAssumption(
    "external:recv", V.AssumptionKind.LIBRARY_BEHAVIOR, "recv returns, or it throws and that ends the program.",
    V.Guarantor.LIBRARY, "libnet 1.0", V.FormalRole.HYPOTHESIS, "returns or ends", V.AuthorKind.HUMAN, (),
    (Dependency(V.DependencyKind.LIBRARY, "recv", sha("libnet")),), ends_by_exception=True)
NO_HOOK = ExternalAssumption(
    "limit:libc/no-hook", V.AssumptionKind.PROGRAM_CODE, "The program sets no hook for recv.", V.Guarantor.COMPONENT_OWNER,
    "for recv", V.FormalRole.AMBIENT, None, V.AuthorKind.HUMAN, (), (), not_used=(UnusedName(
        "set_recv_hook", (InspectedUse("libtls.so.1", sha("libtls"), "It sets one for its own sockets only."),)),))
HOLDS = Precondition("counted", "The buffer is one that its constructor made.", "u32(p) ≤ 4", ("buffer-count",))


@dataclass(frozen=True)
class Target:
    name: str = "one"
    functions: tuple[FunctionFingerprint, ...] = FUNCTIONS
    incomplete: tuple[IncompleteUnit, ...] = ()
    not_modeled: frozenset[str] = frozenset()
    describes: V.DependencyKind | None = V.DependencyKind.DIRECT_CALLERS
    checker: Tool = field(default_factory=lambda: tool("checker"))
    earlier: Target | None = None
    scope: tuple[str, ...] = ("parse", "read_u16")
    kept: tuple[FunctionCorrespondence, ...] = ()
    called: tuple[str, ...] = ("parse",)
    translator: Tool = field(default_factory=lambda: tool("translator"))
    support: Tool = field(default_factory=lambda: tool("support"))
    rewritten: tuple[str, ...] = ()
    generated: tuple[tuple[str, ExternalAssumption], ...] = ()
    differences: tuple[BuildDifference, ...] = ()
    programs: tuple[Program, ...] = (Program("server", PATH, True, None),)
    facts: tuple[ExternalAssumption, ...] = ()
    on_entry: tuple[Precondition, ...] = ()
    proved: bool = True
    component: str = "packet"
    beside: tuple[Target, ...] = ()
    limits: tuple[UncheckedLimit, ...] | None = ()
    elements: tuple[UncheckedLimit, ...] | None = ()
    use: tuple[UncheckedLimit, ...] | None = ()
    uncaught: tuple[ProgramExceptions, ...] = ()
    boundary: tuple[BoundaryFunction, ...] = ()
    searches: tuple[ProgramSearch, ...] = ()
    #: What other projects compile. None means that nothing looked.
    builds: tuple[OtherBuild, ...] | None = ()
    #: Which functions can change an object. None means that nobody looked.
    access: tuple[FactAccess, ...] | None = None
    #: The folder of the analysed project.
    project: str | None = None
    #: The lemma library that is current, and that every proof used.
    library: str | None = None
    #: What sets the recorded calls of a function apart from ones that all fit. None is a lost document.
    recorded: tuple[tuple[str, Mapping[str, Any] | None], ...] = ()
    #: The test environment of the comparisons.
    harness: str = "native"
    #: What to change in the lines that the comparison of a function recorded.
    reached: tuple[tuple[str, Mapping[str, Any]], ...] = ()
    #: How many files the build compiles, with the incomplete ones. None is an older inventory.
    files: int | None = None
    #: The compiled files that the build generated.
    build_wrote: tuple[FileRef, ...] = ()

    def changed(self, name: str, *changed: FunctionFingerprint, removed: tuple[str, ...] = (),
                **settings: Any) -> Target:
        """The next snapshot, with functions replaced or added by name and others removed."""
        rows = {row.linkage_name: row for row in self.functions if row.linkage_name not in removed}
        rows.update({row.linkage_name: row for row in changed})
        return replace(self, name=name, functions=tuple(rows.values()), earlier=self, **settings)

    @cached_property
    def snapshot(self) -> SnapshotRef:
        return snapshot(self.name)

    @cached_property
    def graph(self) -> CallGraph:
        """Every program has a ``main``, so one that calls nothing is added unless the target has its own."""
        own = any(row.linkage_name == "main" for row in self.functions)
        return CallGraph(closed(SnapshotInventory(
            f"inventory-{self.name}", self.snapshot, "release", V.RepresentationKind.LLVM_IR, "rules-1",
            tool("extractor"), self.functions if own else (*self.functions, MAIN), self.incomplete, self.files,
            self.build_wrote)))

    @cached_property
    def assumption(self) -> ExternalAssumption:
        pins = () if self.describes is None else (
            self.graph.dependency(self.describes, self.scope[0] if self.describes is not V.DependencyKind.PROGRAM
                                  else "program"),)
        return ExternalAssumption("caller-length", V.AssumptionKind.CALLER_OBLIGATION,
                                 "Callers pass the real buffer length.", V.Guarantor.CALLER, "serve",
                                 V.FormalRole.HYPOTHESIS, "plain(p, n.toNat)", V.AuthorKind.HUMAN, (), pins)

    @cached_property
    def contract(self) -> ComponentContract:
        needs = (Precondition("length", "n bytes can be read at p", "plain(p, n.toNat)", ("caller-length",)),)
        rows = {row.linkage_name: row for row in self.functions}
        return closed(ComponentContract(
            self.component, "Packet parsing", self.snapshot, "release",
            tuple(ContractFunction(name, V.FunctionRole.INTERNAL if index else V.FunctionRole.ENTRY,
                                   rows[name].qualified_name, name, None, PATH, rows[name].start_line, rows[name].end_line,
                                   () if index else (*needs, *self.on_entry))
                  for index, name in enumerate(self.scope) if name in rows),
            (OutsideInterface("network", "A packet from any host on the network.",
                              tuple(name for name in self.called if name in rows and name in self.scope)),),
            (self.assumption, *(row if row.searched else replace(row, describes=(
                *(item for item in row.describes if item.kind is V.DependencyKind.LIBRARY),
                self.graph.dependency(V.DependencyKind.PROGRAM, "program"))) for row in self.facts)),
            (), self.differences, self.programs))

    @cached_property
    def manifest(self) -> ModelManifest:
        contract, graph = self.contract, self.graph
        named = sorted({name for row in contract.functions for name in contract.callback_names(row.function_id)})
        rows = []
        for key in sorted({key for item in contract.functions for key in graph.closure(item.function_id)}):
            row = graph.rows[key]
            modeled = key not in self.not_modeled
            rows.append(ModelFunction(
                key, row.linkage_name, None, row.qualified_name, row.source_path,
                row.start_line, row.end_line, row.compiler_generated, row.outside,
                V.FunctionModelStatus.MODELED if modeled else V.FunctionModelStatus.NOT_MODELED,
                f"Model.t.{key}.run" if modeled else None,
                sha(f"model {graph.digest(V.DependencyKind.FUNCTION_CLOSURE, row.key)}"
                    + " rewritten" * (key in self.rewritten)) if modeled else None,
                (ModelParameter("p", "const uint8_t *", "Ptr"), ModelParameter("n", "size_t", "BitVec 64")),
                "BitVec 32" if modeled else None, (),
                row.callees, tuple(item.assumption_id for name, item in self.generated if name == key),
                (V.ModelErrorKind.OUT_OF_BOUNDS_READ,),
                None if modeled else V.NotModeledReason.INLINE_ASSEMBLY, None if modeled else "asm at line 3",
                model_dependencies(row.key, (), contract, graph, self.translator, self.support),
                **{field: (places if key == self.scope[0] else ()) if modeled else None for field, places in (
                    ("unchecked_limits", self.limits), ("unchecked_elements", None if self.limits is None else self.elements),
                    ("unchecked_use", self.use))},
                model_text_sha256=sha(f"text {row.key} {row.representation_sha256} {row.types_sha256} {row.build_sha256} "
                                f"{self.support.sha256} {[name for name in row.callees if name in self.not_modeled]}"
                                + " rewritten" * (key in self.rewritten)) if modeled else None))
        return closed(ModelManifest(
            f"model-{self.name}", self.snapshot, contract.ref, graph.inventory.ref, V.ModelGeneration.MECHANICAL,
            V.RepresentationKind.LLVM_IR,
            ModelBuild("release", tool("clang"), "x86_64-linux-gnu",
                       (TranslationUnit(PATH, ("-O0", ""), sha("unit")),), self.project),
            self.translator, self.support, tool("lean"),
            tuple(LeanModule(f"Model.t.{row.function_id}", f"Model/t/{row.function_id}.lean",
                             str(row.model_sha256)) for row in rows if row.modeled),
            tuple(rows), tuple({item.assumption_id: item for _, item in self.generated}.values()), Cost(wall_ms=5),
            uncaught_exceptions=self.uncaught, searches=self.searches, other_builds=self.builds,
            boundary_functions=self.boundary, fact_access=self.access, named_functions=tuple(NamedFunction(name, tuple(
                key for key, row in graph.rows.items() if row.linkage_name == name)) for name in named),
            named_variables=tuple(ModelVariable(name, name, "char[256]", 256, False)
                                  for name in self.contract.variable_names)))

    @cached_property
    def state(self) -> DecisionState:
        """What is known when every comparison of the round is done."""
        return replace(self.compared, description_tests=index_tests(
            (self.part, *(row.part for row in self.beside)), self.told_before))

    @cached_property
    def told_before(self) -> tuple[DescriptionTests, ...]:
        """The contradictions of every earlier snapshot."""
        return () if self.earlier is None else (
            *self.earlier.told_before, *(row for row in self.earlier.documents if row.contradictions))

    @cached_property
    def documents(self) -> tuple[DescriptionTests, ...]:
        """What the recorded calls of each compared function say about each description it needs."""
        described = checkable_descriptions(self.contract, self.manifest)
        special = dict(self.recorded)
        return tuple(closed(replace(DescriptionTests(
            tests_id(name, record), record.snapshot, DocumentRef(name, described[name].content_sha256),
            record.native_build, "random", 7, 40, 2, (), None, sha("transcript"), Cost(container_ms=5),
            basis=basis_of(described[name], self.contract, record), unchecked=()), **(special.get(function_id) or {})))
            for function_id, record in sorted(self.compared.correspondences.items())
            if special.get(function_id, {}) is not None
            for name in needed(self.manifest, function_id, described))

    @cached_property
    def part(self) -> ComparedPart:
        return ComparedPart(self.contract, self.manifest, self.compared.correspondences, self.documents)

    @cached_property
    def compared(self) -> DecisionState:
        """Correspondence evidence is kept from the earlier snapshot when nothing it rests on changed."""
        manifest = self.manifest
        bare = DecisionState(self.contract, manifest, self.graph, {}, self.checker, sha("settings"), sha(self.harness))
        kept = {**(self.earlier.state.correspondences if self.earlier else {}),
                **{row.function_id: row for row in self.kept}}
        records = {key: row for key, row in kept.items() if manifest.function(key) and not compare_dependencies(
            row.depends_on, correspondence_dependencies(key, bare))}
        records |= {row.function_id: closed(FunctionCorrespondence(
            f"tested-{row.function_id}", self.snapshot, manifest.ref, row.function_id, row.model_sha256,
            V.CorrespondenceLevel.TESTED, None, False,
            NativeBuild(tool("clang"), ("-fsanitize=undefined",), "native-image", sha("binary")),
            TestedEvidence("random", 7, 100, 100, 0, 0, (AgreedErrors(V.ModelErrorKind.OUT_OF_BOUNDS_READ, 12),), (),
                           Coverage("branches", 9, 10, ("line 12",)), 3, 3, (), (), sha("transcript"),
                           **self.ran(self.graph.rows[row.key])),
            None, None, correspondence_dependencies(row.function_id, bare), Cost(container_ms=50)))
            for row in manifest.functions if row.modeled and row.function_id not in records}
        return replace(bare, correspondences=records, others={row.component: row.state for row in self.beside},
                       facts=index_facts(self.fact_proofs, self.checker, self.library), proof_library_sha256=self.library,
                       disagreements=KnownDisagreements())

    def ran(self, row: FunctionFingerprint) -> dict[str, Any]:
        """Which code agreed inputs ran: by default every line of the function, or what ``reached`` says about it."""
        if row.source_path is None or row.start_line is None or row.end_line is None:
            return {"places": None}
        lines = tuple(range(row.start_line, row.end_line + 1))
        return {"places": (ComparedPlaces(row.source_path, lines, ()),), "written_at": None if
                row.source_text_sha256 is None else WrittenAt(row.source_path, *lines[:1], *lines[-1:], row.source_text_sha256),
                **dict(self.reached).get(row.linkage_name, {})}

    @cached_property
    def fact_statements(self) -> tuple[FactStatement, ...]:
        return tuple(closed(row.statement) for row in fact_needs(
            (row.assumption_id for row in self.facts), self.contract, self.manifest, self.graph) if row.statement)

    @cached_property
    def fact_proofs(self) -> tuple[FactProof, ...]:
        """A proof of everything the contract's facts need, unless the target is not ``proved``."""
        return tuple(closed(FactProof(
            row.ref, row.fact, row.function_id,
            SatisfiabilityCheck(row.ref.sha256, True, False, (NamedValue("n", "4"),), sha("satisfiable")),
            ProofEvidence(row.ref.sha256, "Proof.fact", (ProofPart("Proof", sha("fact source")),), self.library,
                          True, True, (), self.checker, sha("fact log")),
            "Proved.", False, sha("settings"), Cost(wall_ms=30))) for row in self.fact_statements) if self.proved else ()

    def checks(self, row: Claim, proposition: FrozenProposition, statement: V.CheckAnswer = YES,
               assumption: V.CheckAnswer = YES, limits: V.CheckAnswer = YES, *,
               kind: V.CheckAnswer = YES, arrives: V.CheckAnswer | None = YES,
               checker: Agent = CHECKER) -> tuple[StatementCheck, ...]:
        """The answers about a statement, each assumption it relies on, their kinds, and the entry's input limits.

        ``arrives`` is the answer about the reported input for each condition that leaves it out: yes
        says that it never arrives, and None that nobody was asked.
        """
        contract, manifest, graph = self.contract, self.manifest, self.graph
        state = self.state
        tasks: list[tuple[V.CheckAnswer | None, CheckTask]] = [
            (statement, statement_task(row, proposition, contract, manifest, (EXCERPT,)))]
        tasks.extend(_relied_tasks(Grounds.of(proposition, state), state, assumption, kind))
        tasks.extend((limits, input_limits_task(item.function_id, contract, manifest, graph, (EXCERPT,)))
                     for item in contract.functions if item.role is V.FunctionRole.ENTRY
                     and has_known_caller(item.function_id, contract, manifest, graph))
        tasks.extend((arrives, reported_input(row, proposition, state, name))
                     for name in (reported_inputs(proposition, contract) if arrives else ()))
        return tuple(_answer(answer, task, checker) for answer, task in tasks if answer)

    def checked(self, row: Claim, proposition: FrozenProposition, statement: V.CheckAnswer = YES,
                assumption: V.CheckAnswer = YES, limits: V.CheckAnswer = YES, *,
                kind: V.CheckAnswer = YES, arrives: V.CheckAnswer | None = YES) -> DecisionState:
        state = self.state
        return replace(state, checks=index_checks(
            self.checks(row, proposition, statement, assumption, limits, kind=kind, arrives=arrives)), others={
                **state.others, **{part.state.contract.contract_id: replace(
                    state.others[part.state.contract.contract_id], checks=index_checks(part_checks(part)))
                    for part in Grounds.of(proposition, state).parts}})


def reported_input(row: Claim, proposition: FrozenProposition, state: DecisionState, name: str) -> CheckTask:
    """The question whether the source rules out the reported input that a condition leaves out."""
    condition, subject = state.contract.assumption(name), V.CheckSubject.REPORTED_INPUT
    assert condition is not None
    digest = reported_input_sha256(proposition, condition, state.contract, state.manifest, state.graph, state.others)
    return CheckTask(subject, name, digest or sha("nothing to answer for"), row.ref, AUTHOR, StatementCheckRequest(
        subject, "Does the source rule out that the reported input arrives?", FindingText.of(row), None, (), (),
        (ConditionText.of(condition),), (EXCERPT,), (), lists=()))


def _relied_tasks(ground: Grounds, state: DecisionState, assumption: V.CheckAnswer = YES,
                  kind: V.CheckAnswer = YES) -> list[tuple[V.CheckAnswer, CheckTask]]:
    contract, relied = state.contract, ground.assumption_ids
    return [*((assumption, assumption_task(item, (EXCERPT,), contract=contract, others=state.others,
                                           manifest=state.manifest if item.limits else None))
              for item in assumption_index(contract, state.manifest).values()
              if item.pinned and item.assumption_id in relied
              and (item.keepers is None or set(item.keepers.contracts) <= state.others.keys())),
            *((kind, kind_task(item, contract, (EXCERPT,))) for item in kinds_to_check(relied, contract) if item.pinned)]


def _answer(answer: V.CheckAnswer, task: CheckTask, checker: Agent = CHECKER) -> StatementCheck:
    return closed(task.answered(checker, answer, "See the source.", response_sha256=sha(answer.value),
                                cost=Cost(wall_ms=20, model_calls=1, input_tokens=900, output_tokens=60)))


def part_checks(part: Part) -> tuple[StatementCheck, ...]:
    """A yes to every question about what a decision rests on in another contract."""
    return tuple(_answer(answer, task) for answer, task in _relied_tasks(part.ground, part.state))


def buffered(*functions: FunctionFingerprint, fact: ExternalAssumption = FACT, scope: tuple[str, ...] = (),
             keepers: Mapping[str, Any] | None = None, **settings: Any) -> Target:
    """A target in which ``parse`` reads a buffer object and relies on what the class says about it."""
    rows = {row.linkage_name: row for row in (*FUNCTIONS, *BUFFER, *functions)}
    assert fact.keepers is not None
    fact = replace(fact, keepers=replace(fact.keepers, **(keepers or {})))
    return Target(functions=tuple(rows.values()), facts=(fact,), **{"on_entry": (HOLDS,), **settings}, scope=(
        "parse", "read_u16", *(row.linkage_name for row in BUFFER), *scope))


def shared(*functions: FunctionFingerprint, packet: Mapping[str, Any] | None = None,
           buffers: Mapping[str, Any] | None = None, fact: Mapping[str, Any] | None = None) -> Target:
    """``buffered`` with the buffer's own functions in a second contract, which states the same fact.

    ``packet`` and ``buffers`` change the two targets, and ``fact`` changes how ``buffers`` states the fact.
    """
    rows = {row.linkage_name: row for row in (*FUNCTIONS, *BUFFER, *functions)}
    theirs = replace(FACT, **{"keepers": FactKeepers(
        ("net::Buffer",), ("buffer_new",), ("buffer_add",), ("buffer_free",), contracts=("packet",)), **(fact or {})})
    second = Target(functions=tuple(rows.values()), facts=(theirs,), component="buffers",
                    scope=("buffer_add", "buffer_new", "buffer_free"), called=("buffer_add",))
    ours = replace(FACT, keepers=FactKeepers(("net::Buffer",), (), ("parse",), (), contracts=("buffers",)))
    return replace(Target(functions=tuple(rows.values()), facts=(ours,), on_entry=(HOLDS,),
                          beside=(replace(second, **(buffers or {})),)), **(packet or {}))


def looked(target: Target, *changing: FunctionAccess, **changes: Any) -> Target:
    """The target after its compiled code was searched for functions that can change its objects.

    ``changing`` are the ones found beside those that the contract lists.
    """
    rows = []
    for fact in target.contract.assumptions:
        if fact.keepers is not None:
            listed = tuple(sorted({name for part in (target, *target.beside) for row in part.contract.assumptions
                                   if row.assumption_id == fact.assumption_id and row.keepers for name in row.keepers.listed}))
            rows.append(replace(FactAccess(
                target.component, fact.assumption_id, fact.content_sha256, listed, (PATH,),
                (FoundObject(ObjectKind.LOCAL, "serve", 201),),
                (*(FunctionAccess(name, (AccessWay.WRITE,), ()) for name in listed), *changing), (), (), ()), **changes))
    return replace(target, access=tuple(rows))


def throwing(*answers: tuple[str, bool | None], caller: str = "parse", **settings: Any) -> dict[str, Any]:
    """Settings for a target in which ``caller`` calls ``RECV``, whose description leaves out exceptions.

    There is a program for every answer, which says whether an exception ends it. None is no answer.
    """
    unknown = replace(RECV, statement="recv, compiled as i32 (ptr), is not modeled.", lean_expr=None,
                      formal_role=V.FormalRole.AMBIENT, origin=V.AuthorKind.DETERMINISTIC, ends_by_exception=False)
    caught = UncaughtReason(V.UncaughtKind.HANDLER, "main has a handler for exceptions from its call of serve.", PATH, 205)
    return {
        "facts": (RECV,), "generated": ((caller, unknown),),
        "programs": tuple(Program(name, PATH, True, None) for name, _ in answers),
        "uncaught": tuple(ProgramExceptions(name, PATH, () if ends is None else (
            UncaughtException(None, (RECV.assumption_id,), ends, () if ends else (caught,)),))
            for name, ends in answers), **settings}


def ending(*reasons: V.ReturnKind, caller: str = "parse", **settings: Any) -> dict[str, Any]:
    """Settings for a target in which ``caller`` calls ``recv``, which is said to end the program.

    ``reasons`` say why its compiled code is not known to do so. Without any, the code confirms it.
    """
    ends = replace(RECV, statement="recv, compiled as i32 (ptr), ends the program. It never returns and never throws.",
                   lean_expr=None, formal_role=V.FormalRole.AMBIENT, origin=V.AuthorKind.DETERMINISTIC,
                   ends_by_exception=False)
    body = BoundaryBody("recv", PATH, None, not reasons, tuple(
        ReturnReason(kind, f"Its code says {kind.value}.", PATH, 305) for kind in reasons), ())
    return {"generated": ((caller, ends),), "boundary": (BoundaryFunction.of(
        "recv", V.BoundarySource.CONTRACT, (RECV.assumption_id,), (body,), (RECV.assumption_id,)),), **settings}


def searching(*answers: tuple[str, tuple[NameUse, ...] | None], caller: str = "parse",
              missing: tuple[str, ...] = (), names: tuple[str, ...] = ("set_recv_hook",), **settings: Any) -> dict[str, Any]:
    """Settings for a target in which ``caller`` calls ``recv``, described for programs that set no hook.

    There is a program for every answer, which has the uses of the hook in it. None is no search.
    """
    described = replace(RECV, statement="recv returns.", lean_expr="returns", ends_by_exception=False,
                        limits=(NO_HOOK.assumption_id,))
    unknown = replace(described, statement="recv, compiled as i32 (ptr), is not modeled.", lean_expr=None,
                      formal_role=V.FormalRole.AMBIENT, origin=V.AuthorKind.DETERMINISTIC, limits=())
    return {
        "facts": (described, NO_HOOK), "generated": ((caller, unknown),),
        "programs": tuple(Program(name, PATH, True, None) for name, _ in answers),
        "searches": tuple(ProgramSearch(name, PATH, names, uses, missing) for name, uses in answers if uses is not None),
        **settings}


def describing(*callers: str, **settings: Any) -> dict[str, Any]:
    """Settings for a target in which each of ``callers`` calls ``recv``, which is said to return."""
    described = replace(RECV, statement="recv returns.", lean_expr="returns", ends_by_exception=False)
    unknown = replace(described, statement="recv, compiled as i32 (ptr), is not modeled.", lean_expr=None,
                      formal_role=V.FormalRole.AMBIENT, origin=V.AuthorKind.DETERMINISTIC)
    return {"facts": (described,), "generated": tuple((name, unknown) for name in callers), **settings}


def contradicting(function_id: str) -> tuple[str, dict[str, Any]]:
    """For ``Target.recorded``: a call that ``function_id`` made did something that the description rules out."""
    return function_id, {"contradictions": (Contradiction(function_id, "n = 1", 0, "returns", "it did not return"),)}


def called_by(target: Target, function_id: str) -> DescriptionTests:
    """Calls of a real function made by ``function_id``, one of which its description rules out."""
    return closed(DescriptionTests(
        f"json_at:{function_id}", target.snapshot, DocumentRef("external:json_at", sha("json_at")),
        NativeBuild(tool("clang"), (), "native-image", sha("binary")), "random", 7, 40, 2,
        (Contradiction(function_id, "p = 00 01", 3, "result = has(o, key)", "result = 0"),), None, sha("transcript"),
        Cost(container_ms=5), basis=DescriptionBasis(
            sha("has(o, key)"), target.component, function_id, sha(function_id), sha(target.harness))))


def claim(target: Target, **changes: Any) -> Claim:
    row = Claim("V-1", "list-1", V.ClaimSourceKind.VULNERABILITY_LIST, "V-1", None, (), target.snapshot,
                "Read past the end of the packet", "parse reads one byte past a short packet.", "CWE-125", None,
                (CLAIM_PLACE,), None, None,
                PropertyHint((V.PropertyTemplate.NO_UNDEFINED_BEHAVIOR,), (V.ModelErrorKind.OUT_OF_BOUNDS_READ,),
                             "CWE-125"), ())
    return replace(row, **changes).with_gaps()


def lead(target: Target, **changes: Any) -> Claim:
    """A candidate raised from commits that states no failure of its own."""
    return claim(target, source_kind=V.ClaimSourceKind.HISTORY, statement=None, cwe=None, hint=None,
                 history=HistoryLead(("a" * 40,), "A length check here was changed three times.", "churn", "1"),
                 **changes)


def claim_set(target: Target, *rows: Claim) -> ClaimSet:
    sources = {row.source_id: row.source_kind for row in rows}
    return closed(ClaimSet("claims", "demo", tuple(
        ClaimSource(key, kind, sha(key), sum(row.source_id == key for row in rows))
        for key, kind in sources.items()), rows, ()))


def freeze(target: Target, row: Claim, *, function_id: str = "parse", disputed: tuple[str, ...] = (),
           property: Property = Property(V.PropertyTemplate.NO_UNDEFINED_BEHAVIOR),
           claimed_error_kinds: tuple[V.ModelErrorKind, ...] = (V.ModelErrorKind.OUT_OF_BOUNDS_READ,),
           claimed_endings: tuple[V.RunEnding, ...] = (), **changes: Any) -> FrozenProposition:
    """A statement about ``function_id``, even for a claim it does not answer."""
    contract, manifest, graph = target.contract, target.manifest, target.graph
    modeled = manifest.function(function_id)
    assert modeled is not None
    question = read_question(property, modeled, contract, manifest)
    result = FrozenProposition(
        f"proposition:{row.claim_id}", row.ref, target.snapshot, contract.ref, manifest.ref, function_id,
        tuple(item.function_id for item in manifest.closure(function_id)), question.property,
        claimed_error_kinds, tuple(item.precondition_id for item, _ in question.preconditions),
        used_assumptions(function_id, contract, manifest), disputed, render_statement(question), (),
        ClaimMapping(AUTHOR, "The claim is a read out of bounds in parse.",
                     None if row.statement else "parse reads past the end of p"),
        proposition_dependencies(row, function_id, contract, manifest, graph), claimed_endings=claimed_endings)
    return closed(replace(replace(result, reading=describe(result, row, contract, manifest).lines), **changes))


def native(started_at: str = "parse", level: V.ReproductionLevel = V.ReproductionLevel.COMPONENT_ENTRY,
           setup: tuple[str, ...] = (), reproduced: bool = True) -> NativeReproduction:
    return NativeReproduction(level, started_at, setup, reproduced,
                              "AddressSanitizer: heap-buffer-overflow", sha("binary"), sha("native log"),
                              unproven_state=None if level is V.ReproductionLevel.PROGRAM else ())


def _decided(target: Target, row: Claim, proposition: FrozenProposition, outcome: V.Outcome,
             state: DecisionState | None, **evidence: Any) -> DeterminationResult:
    state = state or target.checked(row, proposition)
    parts: dict[str, Any] = {"satisfiability": None, "proof": None, "sensitivity": None, "counterexample": None,
                             **evidence}
    used = RunUse.of(parts["counterexample"])
    made = derived(row, proposition, state, outcome, used)
    return DeterminationResult(
        result_id(row), row.ref, row.source_kind, row.snapshot, outcome, None, None, "See the evidence.",
        state.contract.ref, state.manifest.ref, proposition.ref, made["assumptions"], made["correspondence"],
        made["checks"], parts["satisfiability"], parts["proof"], parts["sensitivity"],
        parts["counterexample"], None, made["depends_on"],
        V.DecisionBasis.FRESH, "First decision.", None, None, Cost(wall_ms=90, container_ms=80, cost_microusd=0),
        made["facts"], made["build"], made["remaining_effects"], shared=made["shared"],
        ruled_out_inputs=made["ruled_out_inputs"], standing_assumptions=made["standing_assumptions"],
        unchanging=made["unchanging"], claimed_lines=made["claimed_lines"])


def refuted(target: Target, row: Claim, proposition: FrozenProposition, *, state: DecisionState | None = None,
            **changes: Any) -> DeterminationResult:
    """A refutation with every kind of evidence. ``state`` defaults to one in which every check said yes."""
    frozen = proposition.ref.sha256
    return replace(_decided(
        target, row, proposition, V.Outcome.REFUTED, state,
        satisfiability=SatisfiabilityCheck(frozen, True, True, (NamedValue("n", "4"),), sha("satisfiable")),
        proof=ProofEvidence(frozen, "Proof.V1.holds", (ProofPart("Proof", sha("proof source")),), target.library,
                            True, True, ("propext",), target.checker, sha(f"proof log {target.name}")),
        sensitivity=SensitivityCheck(proposition.statement_sha256, V.VariantKind.SEEDED_FAULT, None,
                                     "The length check is removed.", sha("variant model"), True,
                                     V.ModelErrorKind.OUT_OF_BOUNDS_READ, native(), sha("sensitivity"))), **changes)


def confirmed(target: Target, row: Claim, proposition: FrozenProposition, *, state: DecisionState | None = None,
              run: NativeReproduction | None = None, ending: V.RunEnding | None = None,
              **changes: Any) -> DeterminationResult:
    """A confirmation by a failure that ``run`` also shows, from the entry function unless given.

    The failure is a read out of bounds, unless ``ending`` says how the call ended instead.
    """
    return replace(_decided(
        target, row, proposition, V.Outcome.CONFIRMED, state,
        counterexample=Counterexample(proposition.ref.sha256, (NamedValue("n", "1"),), True,
                                      None if ending else V.ModelErrorKind.OUT_OF_BOUNDS_READ, CLAIM_PLACE,
                                      sha("counterexample"), run or native(), ending=ending)), **changes)


def harness(row: Claim, **changes: Any) -> HarnessReading:
    return replace(HarnessReading("harness-1", V.HarnessEngine.CBMC, agent("harness-author"), row.ref, "parse",
                                  "Every buffer access is in bounds.", ("length is at most 64",),
                                  ("buffer is not null",), (), "void harness(void) { parse(buffer, length); }",
                                  ("--unwind", "65"), sha("code")), **changes)


def removed(target: Target, row: Claim, last: Target) -> DeterminationResult:
    """The result for a claim whose code is gone. ``last`` is the last snapshot that had it."""
    followed = follow_claim(row, last.graph, target.graph)
    evidence = removal_evidence(followed, last.graph, target.graph, definitions_in_source=0,
                                search_log_sha256=sha("search log"))
    return code_removed(followed.claim, evidence, Cost(wall_ms=1))


def follows(result: DeterminationResult, previous: RoundBundle,
            evidence: EarlierDecision | None = None) -> DeterminationResult:
    """The result, recorded as the successor of the same claim's decision in an earlier round."""
    before = next(row for row in previous.results if row.claim.id == result.claim.id)
    return follow_on(result, EarlierDecision.of(before, previous.record.round_id), "See the plan.", evidence)


def seen(target: Target, name: str = "parse", kind: V.DisagreementKind = V.DisagreementKind.DIFFERS,
         ran: tuple[str, ...] | None = None, **changes: Any) -> ModelDisagreement:
    """What the search for the claim found: the compiled function does something that its model doesn't."""
    row = model_disagreement(kind, name, target.manifest, target.graph, claim=claim(target).ref, seen="n = 3: 0 and 7",
                             test_sha256=target.compared.native_environment_sha256, case="case 3 0",
                             log_sha256=sha("search log"), ran=ran)
    return closed(replace(row, **changes))


def finished(target: Target, claims: tuple[Claim, ...], propositions: tuple[FrozenProposition, ...],
             results: tuple[DeterminationResult, ...], previous: RoundBundle | None = None,
             ended: tuple[RoundItem, ...] = (), *, whole: ClaimSet | None = None,
             moves: tuple[ClaimMove, ...] = (), elsewhere: tuple[SavedPart, ...] = ()) -> RoundBundle:
    """The bundle of a round that made these records, with what it still needs from the previous one.

    Give ``whole`` when the round has only some claims of its run. ``elsewhere`` are the parts of the
    previous run that claims moved here from.
    """
    state = target.state
    listed = claim_set(target, *claims) if whole is None else closed(
        whole.part(f"claims-{target.component}", [row.claim_id for row in claims]))
    known = {row.claim_id: row for row in claims}
    items = (*(RoundItem.for_decision(row) for row in results), *ended)
    before = previous.inventory if previous else None
    record = closed(MaintenanceRound(
        f"round-{target.name}" + f"-{target.component}" * (whole is not None), "demo",
        before.snapshot if before else None, target.snapshot, state.contract.ref,
        before.ref if before else None, target.graph.inventory.ref, previous.claims.ref if previous else None,
        listed.ref, 0, (), items, count_items(items), total_cost(items), RefutationCount.of(results),
        moves=moves))
    checks = {item.check_id: item for row in propositions if row.claim.id in known
              for item in target.checks(known[row.claim.id], row)}
    proofs = target.fact_proofs
    sources = {sha(name): name.encode() for name, used in (
        ("proof source", any(row.proof for row in results)), ("fact source", proofs)) if used}
    return complete_bundle(RoundBundle(
        record, state.contract, target.graph.inventory, state.manifest, listed, tuple(state.correspondences.values()),
        propositions, results, statement_checks=tuple(checks.values()),
        fact_statements=target.fact_statements if proofs else (), fact_proofs=proofs, sources=sources,
        description_tests=target.documents), previous,
        elsewhere, (row for other in target.beside for row in other.documents))


def dependency(rows: tuple[Dependency, ...], kind: V.DependencyKind) -> Dependency:
    return next(row for row in rows if row.kind is kind)


def without(raw: Mapping[str, Any], name: str) -> dict[str, Any]:
    return {key: value for key, value in raw.items() if key != name}
