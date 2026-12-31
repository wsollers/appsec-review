"""Runs of the job for facts and then of the job for claims, on a small made-up target.

The tools and the proof writer are scripted.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, fields, replace
from functools import cached_property
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any

from appsec_review.config import JobConfig, StepConfig, TaskConfig
from appsec_review.config.operational import operational_changes
from appsec_review.inference import ModelRequest, ModelResult
from appsec_review.jobs import artifacts as A
from appsec_review.jobs import job_lean_determination, job_lean_fact_proof
from appsec_review.jobs.job_lean_determination.job import UNIT_ID
from appsec_review.jobs.job_lean_determination.pieces import CONTENTS
from appsec_review.jobs.job_lean_determination.records import (
    ClaimRow,
    DeterminationRoundItems,
    FactRoundItems,
    FactRow,
)
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.bundle import RoundBundle, complete_bundle, save_bundle
from appsec_review.lean.determination.checker import Compiled, ProofCheck, ProofChecker, ProofModule, Refusal
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.counterexample import (
    Assumptions,
    BrokenDescription,
    FactInputs,
    SearchResult,
    SensitivityResult,
)
from appsec_review.lean.determination.dependencies import Grounds
from appsec_review.lean.determination.facts import FactProof, FactStatement
from appsec_review.lean.determination.finding_words import FindingWords
from appsec_review.lean.determination.identity import Cost, SourceLocation, Tool
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.model import DescriptionTests, ModelDisagreement, ModelManifest, NativeBuild
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import (
    Counterexample,
    DeterminationResult,
    NamedValue,
    ProofEvidence,
    ProofPart,
    SatisfiabilityCheck,
    SensitivityCheck,
)
from appsec_review.lean.determination.rounds import (
    MaintenanceRound,
    RefutationCount,
    count_items,
    total_cost,
)
from appsec_review.lean.determination.run_record import SavedRun, UncoveredClaims, record_run, save_run
from appsec_review.lean.determination.statement_check import StatementCheck, failure_check
from appsec_review.lean.extract.library import IMPORT, support_digest
from appsec_review.observability import EventLog
from appsec_review.runtime import JobContext
from appsec_review.runtime.artifacts import (
    Artifact,
    artifact_output_dir,
    flip_current_symlink,
    write_instance_status,
)
from appsec_review.runtime.configuration import CONFIGURATION_SCHEMA, REVISION_SCHEMA
from appsec_review.runtime.oom_guard import synthesize_degraded_job_artifacts
from appsec_review.storage.shared import publication_scope
from tests.unit.job_lean_statement_check import scene
from tests.unit.job_lean_statement_check.scene import checker, failure_reader, reply, write_source
from tests.unit.lean_determination import runs
from tests.unit.lean_determination.examples import (
    CLAIM_PLACE,
    PATH,
    ROOT,
    Target,
    claim,
    claim_set,
    closed,
    freeze,
    native,
    part_checks,
    sha,
    tool,
)
from tests.unit.lean_determination.scenes import Scene

OUT_OF_BOUNDS = V.ModelErrorKind.OUT_OF_BOUNDS_READ
ANSWER = "appsec-review/lean-proof-answer/2"
PROOF = "by\n  omega"


def target(**changes: Any) -> Target:
    """``parse`` is called from the network."""
    return usable(scene.target(called=("parse",)), **changes)


def usable(place: Target, **changes: Any) -> Target:
    """The target, with the contracts beside it, with models that the installed support library can compile."""
    return replace(place, support=Tool("support", "1", support_digest()),
                   beside=tuple(usable(row) for row in place.beside), **changes)


def _settings(place: Target) -> dict[str, Any]:
    return {row.name: getattr(place, row.name) for row in fields(Target)}


class CompiledTwice(Target):
    """A target with a second compiled version of ``parse``, ``parse_b``."""

    @classmethod
    def of(cls, place: Target) -> CompiledTwice:
        return cls(**_settings(place))

    @property
    def once(self) -> Target:
        return Target(**_settings(self))

    @property
    def _scene(self) -> Scene:
        place = self.once
        return Scene(place.contract, place.manifest, place.graph).compiled_twice()

    @property
    def graph(self) -> CallGraph:
        return self._scene.graph

    @property
    def contract(self) -> ComponentContract:
        return self._scene.contract

    @property
    def manifest(self) -> ModelManifest:
        return self._scene.manifest


class Calling(Target):
    """A target in which each model imports those of the functions it calls, as generated models do."""

    @classmethod
    def of(cls, place: Target) -> Calling:
        return cls(**_settings(place))

    @cached_property
    def manifest(self) -> ModelManifest:
        made = super().manifest
        digests = {row.module: sha(_module(self, row.module)) for row in made.modules}
        return closed(replace(
            made, modules=tuple(replace(row, sha256=digests[row.module]) for row in made.modules),
            functions=tuple(replace(row, model_sha256=digests[f"Model.t.{row.function_id}"]) for row in made.functions)))


def edited(place: Target, name: str, **settings: Any) -> Target:
    """The next snapshot, in which one function was compiled to something else."""
    row = next(row for row in place.functions if row.linkage_name == name)
    return place.changed("next", replace(row, representation_sha256=sha("another body")),
                         **{"beside": tuple(edited(item, name) for item in place.beside), **settings})


def finding(place: Target, number: int = 1, **changes: Any) -> Claim:
    return claim(place, **{"claim_id": f"V-{number}", "source_finding_id": f"UPSTREAM-{number}",
                           "locations": (SourceLocation(PATH, 7, 7),), **changes})


def answered(answer: str, **changes: Any) -> dict[str, Any]:
    return {"schema": ANSWER, "answer": answer, "definitions": None, "lemmas": [], "more": False, "needs": [],
            "missing": None, "rationale": "The bounds follow.", **changes}


def lemma(name: str, proof: str = PROOF, statement: str | None = ": 1 < 2", offered: bool = True) -> dict[str, Any]:
    return {"name": name, "statement": statement, "proof": proof, "offered": offered}


def lemmas(*rows: dict[str, Any], **changes: Any) -> ModelResult:
    return reply(answered("lemmas", lemmas=list(rows), **changes))


def proves(proof: str = PROOF, *before: dict[str, Any], **changes: Any) -> ModelResult:
    """The proof of the statement, with lemmas ``before`` it."""
    return lemmas(*before, lemma("statement_holds", proof, None, False), **changes)


def needs(*names: str, what: str = "It returns.") -> ModelResult:
    return reply(answered("needs", needs=[{"function": f"Model.t.{name}", "lemma": what} for name in names]))


def gives_up(missing: str = "Nothing bounds n.") -> ModelResult:
    return reply(answered("gave_up", missing=missing))


def is_about(task: Mapping[str, Any], name: str) -> bool:
    """Whether the writer is asked to prove a statement about this function."""
    return "statement" in task and re.search(rf"\b{name}\b", task["statement"]["meaning"][1]) is not None


def error_in(text: str, name: str, message: str = "unsolved goals") -> str:
    """What Lean says when the proof of one lemma in a module is wrong."""
    module, lines = re.search(r"^namespace Lemmas\.(\S+)", text, re.M)[1], text.split("\n")
    line = next(number for number, row in enumerate(lines, 1) if row.startswith(f"theorem {name} ")) + 2
    return f"/scratch/AppsecReviewProof/{module}.lean:{line}:2: error: {message}"


class Writer:
    """Answers with what ``choose`` returns for the question, or raises it, and remembers the requests."""

    def __init__(self, choose: Callable[[Mapping[str, Any]], ModelResult | Exception] = lambda _: proves()) -> None:
        self._choose, self._lock = choose, threading.Lock()
        self.requests: list[ModelRequest] = []

    def __call__(self, request: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        with self._lock:
            self.requests.append(request)
            said = self._choose(request.summary)
        if isinstance(said, Exception):
            raise said
        return said

    @classmethod
    def in_turn(cls, *answers: ModelResult | Exception) -> Writer:
        rest = list(answers)
        return cls(lambda _: rest.pop(0))


TOOLS = ("container", "model", "proof check")


def broken(tool: str, function_id: str, name: str) -> dict[str, Any]:
    """Arguments of ``run`` with which one tool fails whenever it works on a statement about one function."""
    error, mark = OSError(f"the {tool} is gone"), f"  -- {function_id}"

    def write(task: Mapping[str, Any]) -> ModelResult | Exception:
        if not is_about(task, name):
            return proves()
        return error if tool == "model" else proves(PROOF + mark)

    def answer(usual: Callable[..., Any]) -> Callable[..., Any]:
        def work(*about: Any) -> Any:
            if tool == "container" and about[-1].function_id == function_id:
                raise error
            return usual(about[-1])
        return work

    return {"writer": Writer(write), "searched": answer(passes), "tried": answer(allows),
            "refuses": lambda source: error if tool == "proof check" and mark in source else None}


@dataclass
class Workbench:
    """Every tool of the job. ``searched``, ``varied``, ``tried`` and ``refuses`` replace the usual answers.

    ``used`` lists what ran, in order, as pairs of the tool and what it was used for.
    """

    logs: Path
    checker: Any
    searched: Callable[[Claim, FrozenProposition], SearchResult] = lambda row, statement: passes(statement)
    varied: Callable[[Claim, FrozenProposition], SensitivityResult] = lambda row, statement: varies(statement)
    tried: Callable[[FactStatement], FactInputs] = lambda statement: allows(statement)
    refuses: Callable[[str], str | tuple[Refusal, str] | Exception | None] = lambda source: None
    used: list[tuple[str, str]] = field(default_factory=list)
    entries: dict[str, tuple[str, ...]] = field(default_factory=dict)
    statements: set[str] = field(default_factory=set)
    closed: bool = False

    def execute(self) -> None:
        """Stands for a run of the Lean container."""

    # -- what Workshop offers

    def __call__(self, unit: Any, resolved: Any, budget: Any, meter: Any) -> Workbench:
        meter.watch(self, "lean")
        self.closed = False
        return self

    def proof_checker(self) -> Any:
        self.execute()
        return self.checker

    def tools(self, ground: Any) -> Workbench:
        return self

    def compiled_models(self) -> dict[str, Any]:
        return {"compiled": 0, "reused": 0, "previous_unusable": None}

    def close(self) -> None:
        self.closed = True

    # -- what ComponentTools offers

    def _run(self, tool: str, subject: str) -> None:
        self.used.append((tool, subject))
        self.execute()

    def open_search(self) -> None:
        self._run("open_search", "")

    def open_checker(self) -> None:
        self._run("open_checker", "")

    def search(self, row: Claim, statement: FrozenProposition, entries: Iterable[tuple[str, Any]]) -> SearchResult:
        self._run("search", row.claim_id)
        self.entries[row.claim_id] = tuple(name for name, _ in entries)
        return replace(self.searched(row, statement), files=(self._log("search.json"),))

    def native_build(self, seen: BrokenDescription) -> NativeBuild:
        return NativeBuild(tool("clang"), seen.arguments, "native-image", seen.binary_sha256)

    def sensitivity(self, row: Claim, statement: FrozenProposition) -> SensitivityResult:
        self._run("sensitivity", row.claim_id)
        return self.varied(row, statement)

    def allowed_input(self, statement: FactStatement) -> FactInputs:
        self._run("allowed_input", statement.function_id)
        return self.tried(statement)

    def prepare(self, statement: Any) -> Any:
        self.statements.add(statement.statement.module)
        return statement

    def check(self, question: Any, theorem: str, proof: Sequence[ProofModule]) -> ProofCheck:
        self._run("check", question.function_id)
        refusal, said = self._verdict(proof[-1])
        parts = tuple(ProofPart(row.name, row.sha256) for row in _reached(proof))
        evidence = None if refusal else ProofEvidence(
            question.ref.sha256, theorem, parts, None, True, True, (), self.checker, sha("log"))
        return ProofCheck(evidence, refusal, said, self._log("check.json"), sha("log"))

    def compile_module(self, question: Any, proof: Sequence[ProofModule]) -> Compiled:
        self._run("compile", proof[-1].name)
        used = {name for row in _reached(proof) for name in IMPORT.findall(row.text)}
        assert question is not None or not used & {*self.statements, *CONTENTS}, "a statement brings them"
        refusal, said = self._verdict(proof[-1])
        return Compiled(refusal, proof[-1].name if refusal else None, said, self._log("compile.json"), sha("log"))

    def _verdict(self, module: ProofModule) -> tuple[Refusal | None, str]:
        said = self.refuses(module.text)
        if isinstance(said, Exception):
            raise said
        return said if isinstance(said, tuple) else (Refusal.DOES_NOT_COMPILE if said else None, said or "")

    def fact_proof(self, *args: Any) -> FactProof:
        return ProofChecker.fact_proof(SimpleNamespace(tool=self.checker), *args)

    def _log(self, name: str) -> Path:
        self.logs.mkdir(exist_ok=True)
        path = self.logs / f"{threading.get_ident()}-{name}"
        path.write_text(json.dumps({"log": name}))
        return path


def _reached(modules: Sequence[ProofModule]) -> list[ProofModule]:
    """The last module and those it needs. Each one may only import earlier ones."""
    named, found = {modules[-1].name}, []
    for row in reversed(modules):
        if row.name in named:
            found.append(row)
            named |= set(IMPORT.findall(row.text))
    assert named & {row.name for row in modules} == {row.name for row in found}
    return found[::-1]


def satisfiable(statement: Any, exercised: bool = True) -> SatisfiabilityCheck:
    return SatisfiabilityCheck(statement.ref.sha256, True, exercised, (NamedValue("n", "4"),), sha("satisfiable"))


def passes(statement: FrozenProposition, **changes: Any) -> SearchResult:
    """No failing input, and the assumptions are met by some input."""
    return replace(SearchResult(None, False, satisfiable(statement), {}, Assumptions.SATISFIED, 300, 200), **changes)


def fails(statement: FrozenProposition, run: Any = None, **changes: Any) -> SearchResult:
    """A failure in the claimed way, which the native code shows too."""
    example = Counterexample(statement.ref.sha256, (NamedValue("n", "1"),), True, OUT_OF_BOUNDS,
                             replace(CLAIM_PLACE, start_line=7), sha("counterexample"), run or native())
    return passes(statement, counterexample=replace(example, **changes), as_claimed=True, failing=1)


def varies(statement: FrozenProposition) -> SensitivityResult:
    return SensitivityResult(SensitivityCheck(
        statement.statement_sha256, V.VariantKind.SEEDED_FAULT, None, "The length check is removed.", sha("variant"),
        True, OUT_OF_BOUNDS, native(), sha("sensitivity")), ())


def allows(statement: FactStatement) -> FactInputs:
    return FactInputs(satisfiable(statement, exercised=False))


@dataclass(frozen=True)
class Given:
    """What the jobs before this one published."""

    target: Target
    claims: tuple[Claim, ...]
    statements: tuple[FrozenProposition, ...]
    checks: tuple[StatementCheck, ...] = ()
    settled: tuple[DeterminationResult, ...] = ()
    other_builds: tuple[SnapshotInventory, ...] = ()

    @classmethod
    def of(cls, place: Target, *claims: Claim, settled: tuple[DeterminationResult, ...] = (), freezes: Any = freeze,
           **answers: V.CheckAnswer) -> Given:
        """A statement for every claim that is not ``settled``. ``answers`` are those of ``Target.checks``.

        Every question about a contract beside this one has a yes.
        """
        done = {row.claim.id for row in settled}
        statements = {row.claim_id: freezes(place, row) for row in claims if row.claim_id not in done}
        checks = {item.ref: item for row in claims if row.claim_id in statements for item in (
            *place.checks(row, statements[row.claim_id], checker=checker().agent, **answers),
            *_elsewhere(place, statements[row.claim_id]))}
        return cls(place, claims, tuple(statements.values()), tuple(checks.values()), settled)

    @classmethod
    def unnamed(cls, place: Target, freezes: Any = None) -> Given:
        """A finding whose rule says nothing about the kind of failure, which its author read as out of bounds."""
        def named(place: Target, row: Claim) -> FrozenProposition:
            return freeze(place, row, mapping=replace(freeze(place, row).mapping, failure_classes=(
                V.FailureClass.OUT_OF_BOUNDS,)))

        return cls.of(place, finding(place, cwe=None, hint=None), freezes=freezes or named)

    def read_as(self, *classes: V.FailureClass, said: str = "reply") -> Given:
        """With an answer of the agent that names the failures in the finding."""
        (row,) = self.claims
        return replace(self, checks=(*self.checks, closed(failure_check(
            FindingWords.of(row), failure_reader().agent, classes, "The text says so.", response_sha256=sha(said),
            cost=Cost(model_calls=1)))))

    @property
    def places(self) -> tuple[Target, ...]:
        return self.target, *self.target.beside

    @property
    def files(self) -> dict[Artifact, dict[str, Any]]:
        files: dict[Artifact, dict[str, Any]] = {
            A.LEAN_CLAIM_SET: {"lean-claim-set.json": claim_set(self.target, *self.claims).to_dict()},
            A.LEAN_SNAPSHOT_INVENTORY: {f"{row.build_profile}/snapshot-inventory.json": row.to_dict()
                                        for row in (self.target.graph.inventory, *self.other_builds)},
            A.LEAN_FROZEN_PROPOSITION: _named(self.statements),
            A.LEAN_UNFROZEN_RESULT: _named(self.settled),
            A.LEAN_STATEMENT_CHECK: _named(self.checks),
        }
        for place in self.places:
            for artifact, documents in _component_files(place).items():
                files.setdefault(artifact, {}).update(documents)
        return files


def _component_files(place: Target) -> dict[Artifact, dict[str, Any]]:
    state, folder = place.state, place.component
    contract, manifest = state.contract, state.manifest
    return {
        A.LEAN_COMPONENT_CONTRACT: {f"{folder}/component-contract.json": contract.to_dict()},
        A.LEAN_MODEL_MANIFEST: {f"{folder}/model-manifest.json": manifest.to_dict()},
        A.LEAN_MODEL_PACKAGE: {f"{folder}/{row.path}": _module(place, row.module) for row in manifest.modules},
        A.LEAN_FUNCTION_CORRESPONDENCE: {f"{folder}/{row.function_id}.json": row.to_dict()
                                         for row in state.correspondences.values()},
        A.LEAN_DESCRIPTION_TESTS: {f"{folder}/{key.split(':')[-1][:20]}.json": row
                                   for key, row in _named(place.documents).items()},
        A.LEAN_CORRESPONDENCE_ROUND_ITEMS: {f"{folder}/{PurePosixPath(A.LEAN_CORRESPONDENCE_ROUND_ITEMS.pattern).name}": {
            "manifest": {"id": manifest.manifest_id, "sha256": manifest.ref.sha256},
            "native_environment_sha256": state.native_environment_sha256}},
    }


def differing(given: Given, *items: ModelDisagreement) -> dict[Artifact, dict[str, Any]]:
    """The files of a comparison that also found these inputs, on which a model did something else than its code."""
    folders = {place.state.contract.contract_id: place.component for place in given.places}
    return {
        A.LEAN_COMPARISON_DISAGREEMENT: {
            f"{folders[row.contract_id]}/{row.ref.sha256[:20]}.json": row.to_dict() for row in items},
        A.LEAN_CORRESPONDENCE_ROUND_ITEMS: {
            name: {**document, "disagreements": [
                plain(row.ref) for row in items if folders[row.contract_id] == name.split("/")[0]]}
            for name, document in given.files[A.LEAN_CORRESPONDENCE_ROUND_ITEMS].items()}}


def _elsewhere(place: Target, statement: FrozenProposition) -> list[StatementCheck]:
    """The answers about what the statement rests on in the contracts beside this one."""
    return [closed(replace(row, checker=checker().agent))
            for part in Grounds.of(statement, place.state).parts for row in part_checks(part)]


def _module(place: Target, name: str) -> str:
    """The text whose digest the example manifest gives for a module."""
    key = name.removeprefix("Model.t.")
    if isinstance(place, CompiledTwice):
        return name if key == "parse_b" else _module(place.once, name)
    calls = place.graph.rows[key].callees if isinstance(place, Calling) else ()
    imports = "".join(f"import Model.t.{callee}\n" for callee in calls)
    return imports + f"model {place.graph.digest(V.DependencyKind.FUNCTION_CLOSURE, place.graph.rows[key].key)}" + (
        " rewritten" * (key in place.rewritten))


def _named(rows: Iterable[Any]) -> dict[str, Any]:
    return {f"{row.ref.sha256}.json": row.to_dict() for row in rows}


@dataclass(frozen=True)
class Ran:
    """``context`` and ``result`` are those of the job for claims, ``facts_job`` has them of the job for facts."""

    given: Given
    context: JobContext
    result: Mapping[str, Any]
    facts_job: tuple[JobContext, Mapping[str, Any]] | None
    bench: Workbench
    writer: Writer

    @property
    def unit(self) -> Mapping[str, Any]:
        return self.result["outputs"][UNIT_ID]

    @property
    def facts_unit(self) -> Mapping[str, Any]:
        return self.facts_job[1]["outputs"][job_lean_fact_proof.job.UNIT_ID]

    def folder(self, artifact: Artifact) -> Path:
        return artifact_output_dir(self.context.run_root / "jobs" / artifact.job / "default" / "attempt_0001", artifact)

    def _records(self, artifact: Artifact, kind: Any) -> list[Any]:
        return [kind.from_mapping(json.loads(path.read_bytes())) for path in sorted(self.folder(artifact).glob("*.json"))]

    @property
    def results(self) -> dict[str, DeterminationResult]:
        return {row.claim.id: row for row in self._records(A.LEAN_DETERMINATION_RESULT, DeterminationResult)}

    @property
    def decided(self) -> dict[str, tuple[str, str | None]]:
        return {name: (row.outcome.value, row.undecided_reason and row.undecided_reason.value)
                for name, row in self.results.items()}

    @property
    def fact_proofs(self) -> list[FactProof]:
        return self._records(A.LEAN_FACT_PROOF, FactProof)

    @property
    def disagreements(self) -> list[ModelDisagreement]:
        return self._records(A.LEAN_MODEL_DISAGREEMENT, ModelDisagreement)

    @property
    def contradictions(self) -> list[DescriptionTests]:
        return self._records(A.LEAN_BROKEN_DESCRIPTION, DescriptionTests)

    @property
    def outside_answers(self) -> list[StatementCheck]:
        return self._records(A.LEAN_OUTSIDE_ANSWER_CHECK, StatementCheck)

    @property
    def facts(self) -> tuple[FactRow, ...]:
        return tuple(row for record in self._records(A.LEAN_FACT_ROUND_ITEMS, FactRoundItems) for row in record.facts)

    @property
    def items(self) -> DeterminationRoundItems:
        (record,) = self._records(A.LEAN_DETERMINATION_ROUND_ITEMS, DeterminationRoundItems)
        return record

    def row(self, claim_id: str = "V-1") -> ClaimRow:
        return next(row for row in self.items.claims if row.claim.id == claim_id)

    def fact(self, function_id: str) -> FactRow:
        return next(row for row in self.facts if row.statement.id.endswith(function_id))

    def steps(self, claim_id: str = "V-1") -> list[tuple[str, str]]:
        return [(row.kind.value, row.result.value) for row in self.row(claim_id).steps]

    def used(self, tool: str) -> list[str]:
        return [subject for name, subject in self.bench.used if name == tool]

    @property
    def sources(self) -> dict[str, bytes]:
        return {path.stem: path.read_bytes() for artifact in (A.LEAN_FACT_PROOF_SOURCE, A.LEAN_PROOF_SOURCE)
                for path in sorted(self.folder(artifact).glob("*.lean"))}

    def saved(self, pattern: str) -> list[str]:
        """The files that either job kept of what was run."""
        return [path.read_text("utf-8") for artifact in (A.LEAN_FACT_TOOL_IO, A.LEAN_DETERMINATION_TOOL_IO)
                for path in sorted(self.folder(artifact).glob(pattern)) if path.is_file()]

    def check_output(self) -> None:
        done = [(job_lean_determination, (self.context, self.result))]
        if self.facts_job is not None:
            done.append((job_lean_fact_proof, self.facts_job))
        for job, (context, result) in done:
            for validate in job.build_job().output_validators:
                validate(context, result)

    def as_round(self, previous: RoundBundle | None = None, component: str | None = None) -> RoundBundle:
        """What the round job keeps of this run for one contract: its records exactly as they were published."""
        place = next(row for row in self.given.places if component in (None, row.component))
        state, inventory = place.state, place.graph.inventory
        home = {row.claim.id: row.contract.id for row in self.given.statements}
        mine = tuple(row for row in self.given.claims
                     if home.get(row.claim_id, self.given.target.component) == place.component)
        whole, results = claim_set(place, *self.given.claims), tuple(self.results[row.claim_id] for row in mine)
        claims = whole if mine == self.given.claims else whole.part(f"claims-{place.component}", [row.claim_id for row in mine])
        facts = [row for row in self.facts if row.contract_id == place.component]
        named = {ref for row in facts for ref in (row.statement, row.proof)}
        proofs = [row for row in self.fact_proofs if row.ref in named]
        used = {key for row in (*results, *proofs) if row.proof is not None for key in row.proof.source_sha256s}
        items = (*(row.item for row in self.items.claims if row.claim.id in {claim.claim_id for claim in mine}), *(row.item for row in facts))
        before = previous.inventory if previous else None
        record = MaintenanceRound(
            f"round-{place.name}-{place.component}", "demo", before and before.snapshot, place.snapshot, state.contract.ref,
            before and before.ref, inventory.ref, previous.claims.ref if previous else None, claims.ref, 0, (), items,
            count_items(items), total_cost(items), RefutationCount.of(results))
        found = {row.component: (*row.documents, *(item for item in self.contradictions
                                                   if item.basis.contract_id == row.component)) for row in self.given.places}
        others = (row for name, rows in found.items() if name != place.component for row in rows)
        return complete_bundle(RoundBundle(
            record, state.contract, inventory, state.manifest, claims, tuple(state.correspondences.values()),
            tuple(row for row in self.given.statements if row.contract.id == place.component), results,
            statement_checks=(*self.given.checks, *self.outside_answers),
            fact_statements=tuple(row for row in self._records(A.LEAN_FACT_STATEMENT, FactStatement) if row.ref in named),
            fact_proofs=tuple(proofs), sources={name: data for name, data in self.sources.items() if name in used},
            description_tests=found[place.component],
            disagreements=tuple(row for row in self.disagreements if row.contract_id == place.component)),
            previous, compared=others)

    def as_run(self) -> dict[str, Any]:
        """The same for every contract, with the record of the whole run, as arguments of the next ``run``."""
        place, bundles = self.given.target, [self.as_round(component=row.component) for row in self.given.places]
        whole, inventory = claim_set(place, *self.given.claims), place.graph.inventory
        uncovered = UncoveredClaims(f"round-{place.name}-uncovered", (inventory,), whole.part("claims-uncovered", ()), (), ())
        return {"previous": bundles, "previous_run": record_run(
            f"run-{place.name}", place.snapshot, whole, bundles, uncovered, (runs.DONE,))}


def run(root: Path, given: Given, writer: Writer | None = None, *, name: str = "run-1",
        previous: Iterable[RoundBundle] = (), previous_run: SavedRun | None = None, named: str = "",
        source: str = scene.SOURCE, without: Iterable[Artifact] = (),
        settings: Mapping[str, Any] | None = None, revised: Mapping[str, Any] | None = None, facts: bool = True,
        facts_failed: bool = False, files: Mapping[Artifact, Mapping[str, Any]] | None = None,
        between: Callable[[Path], object] | None = None, rounds_named: bool = True, **answers: Any) -> Ran:
    """Run both jobs with their validators. ``answers`` are the scripted answers of the ``Workbench``.

    ``named`` is the file in its folder that the configured path of each earlier round names, if any.
    Without ``facts`` only the job for claims runs. With ``facts_failed`` it finds what the runtime leaves of a job
    for facts that failed twice. ``revised`` are settings that were changed after the job for facts.
    ``files`` replaces documents of ``given``. ``between`` gets the folder of what the job for facts published before
    the other job starts. Without ``rounds_named`` the configuration has no settings of the model job.
    """
    run_root, rounds = root / name, []
    _publish(run_root, {key: {} if key in set(without) else row
                        for key, row in {**given.files, **(files or {})}.items()})
    for number, bundle in enumerate(previous):
        folder = root / f"{name}-round-{number}"
        rounds.append({"contract_id": bundle.contract.contract_id, "path": str((folder / named).relative_to(ROOT)),
                       "sha256": save_bundle(folder, bundle).sha256})
    shared: dict[str, Any] = {"previous_rounds": rounds}
    if previous_run is not None:
        folder = root / f"{name}-previous"
        shared["previous_run"] = {"path": str(folder.relative_to(ROOT)),
                                  "sha256": save_run(folder, previous_run, previous).sha256}
    settings, configuration = {"enabled": True, **(settings or {})}, run_root / "data" / "configuration"
    base = _configure(configuration, settings, shared if rounds_named else None)
    changed = {**settings, **revised} if revised else settings
    latest = _configure(configuration / "revisions", changed, shared, base) if revised else base
    writer, bench = writer or Writer(), Workbench(root / f"{name}-logs", given.target.checker, **answers)
    checkout = write_source(root / f"{name}-source", source)

    def perform(module: Any, own: Mapping[str, Any], version: str, failed: bool = False,
                ) -> tuple[JobContext, Mapping[str, Any]]:
        attempt = run_root / "jobs" / module.JOB_ID / "default" / "attempt_0001"
        attempt.mkdir(parents=True)
        job = module.build_job(infer=writer, open_toolbox=bench)
        ((step, (task,)),) = module.TOPOLOGY.items()
        context = JobContext(
            name, "attempt_0001", "unit", ROOT, run_root, attempt, root / "metadata", {},
            JobConfig(module.JOB_ID, job.name, 1, None, own,
                      {step: StepConfig(step, 1, {}, {task: TaskConfig(task, 1, {})})}),
            EventLog(attempt / "events.jsonl"), target_root=checkout, resolved_config_sha256=version,
            produces=module.PRODUCES, consumes=module.CONSUMES)
        if failed:
            synthesize_degraded_job_artifacts(job, context, [{"reason": "the worker was killed twice"}])
            return context, {}
        for validate in job.input_validators:
            validate(context, None)
        with publication_scope(context):
            result = job.handler(context)
        for trace in attempt.rglob("traceback.txt"):
            raise AssertionError(trace.read_text())
        assert bench.closed or not bench.used
        for validate in job.output_validators:
            validate(context, result)
        return context, result

    before = None
    if facts or facts_failed:
        before = perform(job_lean_fact_proof, {name: value for name, value in settings.items()
                                               if name in ("enabled", "workers", "total_seconds")}, base, facts_failed)
        _succeeded(before[0].attempt_root)
        if between is not None:
            between(before[0].attempt_root / "out")
    return Ran(given, *perform(job_lean_determination, changed, latest), None if facts_failed else before, bench, writer)


def _configure(folder: Path, settings: Mapping[str, Any], shared: Mapping[str, Any] | None, base: str | None = None) -> str:
    """Store one version of the run's configuration, as a change of ``base`` if there is one."""
    models = {} if shared is None else {"job_lean_model_generation": {"settings": shared}}
    document = {"jobs": {**models, "job_lean_determination": {"settings": settings},
                         "job_lean_statement_check": {"settings": {}}}}
    text = json.dumps(document)
    digest = hashlib.sha256(text.encode()).hexdigest()
    manifest = {"schema": CONFIGURATION_SCHEMA, "resolved_sha256": digest, "source_sha256": hashlib.sha256(b"").hexdigest()}
    if base is not None:
        before = json.loads((folder.parent / "resolved.json").read_text())
        manifest |= {"schema": REVISION_SCHEMA, "base_resolved_sha256": base,
                     "operational_changes": operational_changes(before, document)}
        folder = folder / digest
    folder.mkdir(parents=True)
    for name, content in (("resolved.json", text), ("appsec-review.toml", ""), ("manifest.json", json.dumps(manifest))):
        (folder / name).write_text(content)
    return digest


def _publish(run_root: Path, files: Mapping[Artifact, Mapping[str, Any]]) -> None:
    for job_id in sorted({row.job for row in files}):
        attempt = run_root / "jobs" / job_id / "default" / "attempt_0001"
        for artifact, documents in files.items():
            if artifact.job == job_id:
                folder = artifact_output_dir(attempt, artifact)
                for name, document in documents.items():
                    (folder / name).parent.mkdir(exist_ok=True, parents=True)
                    (folder / name).write_text(document if isinstance(document, str) else json.dumps(document))
        _succeeded(attempt)


def _succeeded(attempt: Path) -> None:
    write_instance_status(attempt, run_id=attempt.parents[3].name, job_id=attempt.parents[1].name, instance="default",
                          attempt_id="attempt_0001", terminal_status="SUCCEEDED",
                          started_at="2026-01-01T00:00:00+00:00", completed_at="2026-01-01T00:00:01+00:00",
                          duration_ms=1000)
    flip_current_symlink(attempt.parent, "attempt_0001")
