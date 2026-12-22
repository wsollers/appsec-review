"""A small synthetic target that every determination record can be built for.

``parse`` calls ``read_u16`` and is called by ``serve``. ``Target`` holds one snapshot of it, so a
test changes a function and rebuilds the records that follow from it.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
import hashlib
import json
from pathlib import Path
from typing import Any, TypeVar

from appsec_review.lean.contracts import validate_lean_document
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination._fields import Document
from appsec_review.lean.determination.acceptance import (
    assumption_uses,
    code_removed,
    correspondence_use,
    result_id,
)
from appsec_review.lean.determination.approvals import (
    ApprovalLedger,
    HarnessReading,
)
from appsec_review.lean.determination.bundle import RoundBundle, complete_bundle
from appsec_review.lean.determination.claims import (
    Claim,
    ClaimSet,
    ClaimSource,
    HistoryLead,
    PropertyHint,
)
from appsec_review.lean.determination.component import (
    ComponentContract,
    ContractFunction,
    ExternalAssumption,
    Precondition,
)
from appsec_review.lean.determination.dependencies import (
    DecisionState,
    compare_dependencies,
    correspondence_dependencies,
    decision_dependencies,
    model_dependencies,
    proposition_dependencies,
)
from appsec_review.lean.determination.identity import (
    Cost,
    Dependency,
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
from appsec_review.lean.determination.model import (
    Coverage,
    FunctionCorrespondence,
    LeanModule,
    ModelBuild,
    ModelFunction,
    ModelManifest,
    ModelParameter,
    NativeBuild,
    TestedEvidence,
    TranslationUnit,
)
from appsec_review.lean.determination.packet import ApprovalPacket, build_packet
from appsec_review.lean.determination.proposition import (
    ClaimMapping,
    FrozenProposition,
    LeanStatement,
    Property,
    used_assumptions,
)
from appsec_review.lean.determination.result import (
    Counterexample,
    DeterminationResult,
    EarlierDecision,
    NativeReproduction,
    ProofEvidence,
    SatisfiabilityCheck,
    SensitivityCheck,
)
from appsec_review.lean.determination.reuse import follow_on
from appsec_review.lean.determination.rounds import (
    MaintenanceRound,
    RoundItem,
    count_items,
    total_cost,
)
from appsec_review.lean.determination.tracing import follow_claim, removal_evidence

ROOT = Path(__file__).resolve().parents[3]
PATH = "src/packet.cpp"
D = TypeVar("D", bound=Document)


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


FUNCTIONS = (function("read_u16", 1, "read"), function("parse", 11, "parse", ("read_u16",)),
             function("serve", 21, "serve", ("parse",)))
CLAIM_PLACE = SourceLocation(PATH, 14, None, None, "parse", sha("line"))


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

    def changed(self, name: str, *changed: FunctionFingerprint, removed: tuple[str, ...] = (),
                **settings: Any) -> Target:
        """The next snapshot, with functions replaced or added by name and others removed."""
        rows = {row.linkage_name: row for row in self.functions if row.linkage_name not in removed}
        rows.update({row.linkage_name: row for row in changed})
        return replace(self, name=name, functions=tuple(rows.values()), earlier=self, **settings)

    @property
    def snapshot(self) -> SnapshotRef:
        return snapshot(self.name)

    @property
    def graph(self) -> CallGraph:
        return CallGraph(closed(SnapshotInventory(
            f"inventory-{self.name}", self.snapshot, "release", V.RepresentationKind.LLVM_IR, "rules-1",
            tool("extractor"), self.functions, self.incomplete)))

    @property
    def assumption(self) -> ExternalAssumption:
        pins = () if self.describes is None else (
            self.graph.dependency(self.describes, self.scope[0] if self.describes is not V.DependencyKind.PROGRAM
                                  else "program"),)
        return ExternalAssumption("caller-length", V.AssumptionKind.CALLER_OBLIGATION,
                                 "Callers pass the real buffer length.", V.Guarantor.CALLER, "serve",
                                 V.FormalRole.HYPOTHESIS, "length = buffer.size", V.AuthorKind.HUMAN, (), pins)

    @property
    def contract(self) -> ComponentContract:
        needs = (Precondition("length", "length is the buffer size", "length = buffer.size", ("caller-length",)),)
        rows = {row.linkage_name: row for row in self.functions}
        return closed(ComponentContract(
            "packet", "Packet parsing", self.snapshot, "release",
            tuple(ContractFunction(name, V.FunctionRole.INTERNAL if index else V.FunctionRole.ENTRY, name, name, PATH,
                                   rows[name].start_line, rows[name].end_line, () if index else needs)
                  for index, name in enumerate(self.scope) if name in rows),
            (self.assumption,), ()))

    @property
    def manifest(self) -> ModelManifest:
        contract, graph = self.contract, self.graph
        rows = []
        for key in sorted({key for item in contract.functions for key in graph.closure(item.function_id)}):
            row = graph.rows[key]
            modeled = key not in self.not_modeled
            rows.append(ModelFunction(
                key, row.linkage_name, None, row.qualified_name, row.source_path,
                row.start_line, row.end_line, row.compiler_generated, row.outside,
                V.FunctionModelStatus.MODELED if modeled else V.FunctionModelStatus.NOT_MODELED,
                f"Model.{key}" if modeled else None,
                sha(f"model {graph.digest(V.DependencyKind.FUNCTION_CLOSURE, row.key)}") if modeled else None,
                (ModelParameter("buffer", "const uint8_t *", "Buffer"),), "Result UInt16" if modeled else None,
                row.callees, (), (V.ModelErrorKind.OUT_OF_BOUNDS_READ,),
                None if modeled else V.NotModeledReason.INLINE_ASSEMBLY, None if modeled else "asm at line 3",
                model_dependencies(row.key, (), contract, graph, tool("translator"), tool("support"))))
        return closed(ModelManifest(
            f"model-{self.name}", self.snapshot, contract.ref, graph.inventory.ref, V.ModelGeneration.MECHANICAL,
            V.RepresentationKind.LLVM_IR,
            ModelBuild("release", tool("clang"), "x86_64-linux-gnu",
                       (TranslationUnit(PATH, ("-O0", ""), sha("unit")),)),
            tool("translator"), tool("support"), tool("lean"),
            (LeanModule("Model.Packet", "Model/Packet.lean", sha("module")),), tuple(rows), (), Cost(wall_ms=5)))

    @property
    def state(self) -> DecisionState:
        """Correspondence evidence is kept from the earlier snapshot when nothing it rests on changed."""
        manifest = self.manifest
        bare = DecisionState(self.contract, manifest, self.graph, {}, self.checker, sha("settings"), sha("native"))
        kept = {**(self.earlier.state.correspondences if self.earlier else {}),
                **{row.function_id: row for row in self.kept}}
        records = {key: row for key, row in kept.items() if manifest.function(key) and not compare_dependencies(
            row.depends_on, correspondence_dependencies(key, bare))}
        records |= {row.function_id: closed(FunctionCorrespondence(
            f"tested-{row.function_id}", self.snapshot, manifest.ref, row.function_id, row.model_sha256,
            V.CorrespondenceLevel.TESTED, None,
            NativeBuild(tool("clang"), ("-fsanitize=undefined",), "native-image", sha("binary")),
            TestedEvidence("random", 7, 100, 100, 0, 0, 12, (), Coverage("branches", 9, 10, ("line 12",)), 3, 3,
                           sha("transcript")),
            None, None, correspondence_dependencies(row.function_id, bare), Cost(container_ms=50)))
            for row in manifest.functions if row.modeled and row.function_id not in records}
        return replace(bare, correspondences=records)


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


def freeze(target: Target, row: Claim, *, function_id: str = "parse",
           **changes: Any) -> FrozenProposition:
    state = target.state
    contract, manifest = state.contract, state.manifest
    scoped = contract.function(function_id)
    assert scoped is not None
    result = FrozenProposition(
        f"proposition:{row.claim_id}", row.ref, target.snapshot, contract.ref, manifest.ref, function_id,
        tuple(item.function_id for item in manifest.closure(function_id)),
        Property(V.PropertyTemplate.NO_UNDEFINED_BEHAVIOR), (V.ModelErrorKind.OUT_OF_BOUNDS_READ,),
        tuple(item.precondition_id for item in scoped.preconditions),
        used_assumptions(function_id, contract, manifest), (),
        LeanStatement("Frozen.V1", "Frozen.V1.statement", ("Model.Packet",), "def statement : Prop := True"),
        ClaimMapping(V.AuthorKind.MODEL, "The claim is a read out of bounds in parse.",
                     None if row.statement else "parse reads past the end of buffer"),
        proposition_dependencies(row, function_id, contract, manifest, state.graph))
    return closed(replace(result, **changes))


def native(reproduced: bool = True) -> NativeReproduction:
    return NativeReproduction(V.ReproductionLevel.FUNCTION_HARNESS, reproduced, "AddressSanitizer: heap-buffer-overflow",
                              sha("binary"), sha("native log"))


def _decided(target: Target, row: Claim, proposition: FrozenProposition, outcome: V.Outcome,
             **evidence: Any) -> DeterminationResult:
    state = target.state
    parts: dict[str, Any] = {"satisfiability": None, "proof": None, "sensitivity": None, "counterexample": None,
                             **evidence}
    return DeterminationResult(
        result_id(row), row.ref, row.source_kind, row.snapshot, outcome, None, None, "See the evidence.",
        state.contract.ref, state.manifest.ref, proposition.ref, assumption_uses(proposition, state),
        tuple(correspondence_use(item, state) for item in sorted(proposition.model_functions)),
        parts["satisfiability"], parts["proof"], parts["sensitivity"], parts["counterexample"], None,
        decision_dependencies(row, proposition, state),
        V.DecisionBasis.FRESH, "First decision.", None, None, Cost(wall_ms=90, container_ms=80, cost_microusd=0))


def refuted(target: Target, row: Claim, proposition: FrozenProposition, **changes: Any) -> DeterminationResult:
    frozen = proposition.ref.sha256
    return replace(_decided(
        target, row, proposition, V.Outcome.REFUTED,
        satisfiability=SatisfiabilityCheck(frozen, True, (NamedValue("length", "4"),), sha("satisfiable")),
        proof=ProofEvidence(frozen, "Proof.V1.holds", sha("proof source"), True, True, ("propext",), target.checker,
                            sha(f"proof log {target.name}")),
        sensitivity=SensitivityCheck(proposition.statement_sha256, V.VariantKind.SEEDED_FAULT, None,
                                     "The length check is removed.", sha("variant model"), True,
                                     V.ModelErrorKind.OUT_OF_BOUNDS_READ, native(), sha("sensitivity"))), **changes)


def confirmed(target: Target, row: Claim, proposition: FrozenProposition, **changes: Any) -> DeterminationResult:
    return replace(_decided(
        target, row, proposition, V.Outcome.CONFIRMED,
        counterexample=Counterexample(proposition.ref.sha256, (NamedValue("length", "1"),), True,
                                      V.ModelErrorKind.OUT_OF_BOUNDS_READ, CLAIM_PLACE, sha("counterexample"),
                                      native())), **changes)


def harness(row: Claim, **changes: Any) -> HarnessReading:
    return replace(HarnessReading("harness-1", row.ref, "parse", "Every buffer access is in bounds.",
                                  ("length is at most 64",), ("buffer is not null",), sha("harness"), sha("code")),
                   **changes)


def packet(target: Target, claims: tuple[Claim, ...], propositions: tuple[FrozenProposition, ...],
           ledger: ApprovalLedger = ApprovalLedger("packet"), *, reviewer: str = "Ada", nonce: str = "nonce",
           harnesses: tuple[HarnessReading, ...] = ()) -> ApprovalPacket:
    return closed(build_packet(target.contract, target.manifest, claims, propositions, harnesses, ledger,
                               reviewer=reviewer, nonce=sha(nonce), outcomes_sha256=sha("outcomes")))


def answered(ledger: ApprovalLedger, asked: ApprovalPacket, decision: V.ApprovalDecision = V.ApprovalDecision.APPROVED,
             *, knew_answer: bool = False) -> ApprovalLedger:
    """The ledger after the packet's reviewer gives every question the same answer."""
    return closed(ledger.add(*(
        asked.answer(row.item_id, decision, decided_on="2026-12-23", seconds_spent=30, knew_answer=knew_answer)
        for row in (*asked.assumptions, *asked.findings))))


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


def finished(target: Target, claims: tuple[Claim, ...], propositions: tuple[FrozenProposition, ...],
             results: tuple[DeterminationResult, ...], previous: RoundBundle | None = None) -> RoundBundle:
    """The bundle of a round that made these records, with what it still needs from the previous one."""
    state, listed = target.state, claim_set(target, *claims)
    items = tuple(RoundItem.for_decision(row) for row in results)
    before = previous.inventory if previous else None
    record = closed(MaintenanceRound(
        f"round-{target.name}", "demo", before.snapshot if before else None, target.snapshot,
        before.ref if before else None, target.graph.inventory.ref, previous.claims.ref if previous else None,
        listed.ref, 0, (), items, count_items(items), total_cost(items)))
    return complete_bundle(RoundBundle(
        record, state.contract, target.graph.inventory, state.manifest, listed, tuple(state.correspondences.values()),
        propositions, results, sources={sha("proof source"): b"proof source"} if any(
            row.proof for row in results) else {}), previous)


def dependency(rows: tuple[Dependency, ...], kind: V.DependencyKind) -> Dependency:
    return next(row for row in rows if row.kind is kind)


def without(raw: Mapping[str, Any], name: str) -> dict[str, Any]:
    return {key: value for key, value in raw.items() if key != name}
