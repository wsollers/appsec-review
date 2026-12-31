"""Runs of the freeze job over a made-up target, with a scripted model and a scripted Lean compiler."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass, field, replace
from functools import cached_property
from hashlib import sha256
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.inference import ModelRequest, ModelResult
from appsec_review.jobs.artifacts import (
    LEAN_CLAIM_SET,
    LEAN_COMPONENT_CONTRACT,
    LEAN_CONTRACT_CHOICE,
    LEAN_FREEZE_ROUND_ITEMS,
    LEAN_FROZEN_PROPOSITION,
    LEAN_MODEL_MANIFEST,
    LEAN_MODEL_PACKAGE,
    LEAN_PROPOSITION_FREEZE_TOOL_IO,
    LEAN_SNAPSHOT_INVENTORY,
    LEAN_UNFROZEN_RESULT,
)
from appsec_review.jobs.job_lean_proposition_freeze import JOB_ID, build_job
from appsec_review.jobs.job_lean_proposition_freeze.records import ClaimRow, FreezeRoundItems
from appsec_review.lean.determination.answering import ContractChoice, choose_contracts
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption, Precondition
from appsec_review.lean.determination.identity import Dependency, SnapshotRef
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.model import LeanModule, ModelManifest, ModelParameter
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.vocabulary import (
    AssumptionKind,
    AuthorKind,
    DependencyKind,
    FormalRole,
    Guarantor,
    ModelErrorKind,
)
from appsec_review.lean.extract import library
from appsec_review.lean.runner import LeanCommandOutcome
from appsec_review.runtime import Artifact, Job, JobContext, JobRunner, TargetAccess
from appsec_review.runtime.artifacts import current_link_path
from tests.capture_fakes import build_capture_toml
from tests.unit.job_lean_claim_intake.review import Checkout, Review, toml
from tests.unit.lean_determination.examples import claim_set
from tests.unit.lean_determination.scenes import COPY, Scene, left_open

ANSWER = "appsec-review/lean-statement-choice/1"
RESULT = "BitVec 32"


def module_text(name: str) -> str:
    return f"import CxxModel\nnamespace {name}\n-- the generated model of {name}\nend {name}\n"


@dataclass(frozen=True)
class Modeled(Checkout):
    """The target with signatures, conditions and model modules that statements can be written about."""

    needs: tuple[str, ...] = ("readable(p, n.toNat)",)
    edited: str = ""
    own: tuple[tuple[str, str, str], ...] = ()  # inputs that only the model has
    memcpy: str | None = None  # the installed library whose memcpy parse relies on
    ends: tuple[str, ...] = ()  # functions parse can call that end the program
    outside: tuple[tuple[str, str, str], ...] = ()  # name, compiled type and description of others it can call
    faults: tuple[ModelErrorKind, ...] = (ModelErrorKind.OUT_OF_BOUNDS_READ,)  # what its operations can report

    @property
    def contract(self) -> ComponentContract:
        given = super().contract
        rows = tuple(Precondition(f"p{number}", f"need {number}", text, ("caller-length",))
                     for number, text in enumerate(self.needs))
        stated = tuple(replace(left_open(name, compiled), statement="It does what its manual says.", lean_expr=text,
                               formal_role=FormalRole.HYPOTHESIS, origin=AuthorKind.HUMAN)
                       for name, compiled, text in self.outside)
        return replace(given, assumptions=(*given.assumptions, *stated), functions=tuple(
            replace(row, preconditions=rows) if row.preconditions else row for row in given.functions))

    @property
    def modules(self) -> dict[str, str]:
        return {f"Model.t.{row.linkage_name}": module_text(f"Model.t.{row.linkage_name}") + self.edited
                for row in self.functions}

    @property
    def manifest(self) -> ModelManifest:
        given = super().manifest
        own = (*((("ext", "functions that are not modeled", "Ext"),) if self.outside else ()), *self.own)
        rows = tuple(replace(row, model_symbol=f"Model.t.{row.function_id}.run", result_type=RESULT, possible_errors=self.faults,
                             parameters=tuple(ModelParameter(*item) for item in (*own, *COPY))) if row.modeled else row
                     for row in given.functions)
        relied = () if self.memcpy is None else (ExternalAssumption(
            "library:memcpy", AssumptionKind.LIBRARY_BEHAVIOR, "memcpy copies the bytes.", Guarantor.LIBRARY,
            "As installed in the image.", FormalRole.AMBIENT, None, AuthorKind.DETERMINISTIC, (),
            (Dependency(DependencyKind.LIBRARY, "memcpy", sha256(self.memcpy.encode()).hexdigest()),)),)
        relied += tuple(left_open(symbol, None, ends=True) for symbol in self.ends)
        relied += tuple(left_open(name, compiled) for name, compiled, _ in self.outside)
        rows = tuple(replace(row, assumption_ids=(*row.assumption_ids, *(item.assumption_id for item in relied)))
                     if row.function_id == "parse" else row for row in rows)
        return replace(given, functions=rows, generated_assumptions=relied, support_library=replace(
            given.support_library, sha256=library.support_digest()), modules=tuple(
                LeanModule(name, name.replace(".", "/") + ".lean", sha256(text.encode()).hexdigest())
                for name, text in self.modules.items()))


@dataclass(frozen=True)
class Listed:
    """One more published contract. Without a manifest it has no model."""

    contract: ComponentContract
    manifest: ModelManifest | None = None
    modules: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class CompiledTwice:
    """The records of ``one`` when two units compile ``parse``. ``changes`` go to ``Scene.compiled_twice``."""

    one: Modeled
    changes: Mapping[str, Any] = field(default_factory=dict)

    @cached_property
    def scene(self) -> Scene:
        return Scene(self.one.contract, self.one.manifest, self.one.graph).compiled_twice(**self.changes)

    @property
    def root(self) -> Path:
        return self.one.root

    @property
    def snapshot(self) -> SnapshotRef:
        return self.one.snapshot

    @property
    def graph(self) -> CallGraph:
        return self.scene.graph

    @property
    def contract(self) -> ComponentContract:
        return self.scene.contract

    @property
    def modules(self) -> dict[str, str]:
        return {**self.one.modules, "Model.t.parse_b": module_text("Model.t.parse_b")}

    @property
    def manifest(self) -> ModelManifest:
        digest = sha256(self.modules["Model.t.parse_b"].encode()).hexdigest()
        return replace(self.scene.manifest, modules=(
            *self.one.manifest.modules, LeanModule("Model.t.parse_b", "Model/t/parse_b.lean", digest)))


def said(excludes: Mapping[str, bool]) -> list[dict[str, Any]]:
    """What an answer says of each assumption: whether it excludes what the finding reports."""
    return [{"assumption_id": name, "excludes_finding": value} for name, value in excludes.items()]


def answer(function_id: str = "parse", template: str = "no_undefined_behavior", **changes: Any) -> dict[str, Any]:
    """A usable answer. Expression names, ``may_throw`` and ``may_abort`` go into the property, the rest stays outside."""
    chosen: dict[str, Any] = {"template": template, "ensures": None, "effect": None, "guard": None,
                              "measure": None, "bound": None, "may_throw": False, "may_abort": False}
    outside: dict[str, Any] = {"schema": ANSWER, "answer": "property", "function_id": function_id,
                               "claimed_failure": None, "error_kinds": [], "assumptions": said({"caller-length": False}),
                               "rationale": "It is where the failure would show."}
    for name, value in changes.items():
        (chosen if name in chosen else outside)[name] = value
    return {**outside, "property": chosen}


NOTHING_FITS = {"schema": ANSWER, "answer": "no_property", "rationale": "It is about the order of two calls."}


@dataclass
class Model:
    """Gives its answers in turn. An exception among them is raised, and a function gets the request."""

    answers: Sequence[Any]
    asked: list[ModelRequest] = field(default_factory=list)

    def __call__(self, request: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        self.asked.append(request)
        given = self.answers[min(len(self.asked), len(self.answers)) - 1]
        if callable(given):
            given = given(request)
        if isinstance(given, BaseException):
            raise given
        return ModelResult(given, input_tokens=900, output_tokens=60, served_model="model-a",
                           served_provider="claude-cli")


@dataclass
class Lean:
    """Accepts every module that ``refuse`` does not give a message for. ``stop`` ends every command with a status."""

    refuse: Callable[[str, str], str | None] = lambda name, text: None
    stop: str | None = None
    compiled: list[str] = field(default_factory=list)
    tool_id: str = "tool-lean"

    def lean_flags(self) -> tuple[str, ...]:
        return ("-DmaxHeartbeats=200000",)

    def execute(self, argv: Sequence[str], *, target_mount_dir: Path, scratch_dir: Path,
                environment: Mapping[str, str]) -> LeanCommandOutcome:
        assert argv[-2:] == ["/bin/bash", "build/build.sh"], "only compiling is allowed here"
        if self.stop is not None:
            return LeanCommandOutcome(False, self.stop, 124, "", "", None, "stopped by the test")
        for level in sorted((scratch_dir / "build").glob("level-*")):
            for path in level.read_text().split():
                base = scratch_dir / "out" / path
                said = self.refuse(path.replace("/", "."), (scratch_dir / f"{path}.lean").read_text())
                if said is not None:
                    base.with_name(base.name + ".log").write_text(said)
                    base.with_name(base.name + ".failed").touch()
                    continue
                self.compiled.append(path.replace("/", "."))
                base.with_name(base.name + ".olean").write_bytes(path.encode())
                digest = sha256(path.encode()).hexdigest()
                want = base.with_name(base.name + ".want").read_text()
                base.with_name(base.name + ".stamp").write_text(f"{want} {digest}\n")
        return LeanCommandOutcome(True, "succeeded", 0, "compiled", "", None, None)


@dataclass(frozen=True)
class Outcome:
    status: Mapping[str, Any]
    items: FreezeRoundItems | None
    frozen: dict[str, FrozenProposition]
    unfrozen: dict[str, DeterminationResult]
    folder: Path

    def row(self, claim_id: str = "V-1") -> ClaimRow:
        assert self.items is not None
        return next(row for row in self.items.claims if row.claim.id == claim_id)

    def stored(self, folder: str, name: str) -> Any:
        text = (self.folder / LEAN_PROPOSITION_FREEZE_TOOL_IO.name / folder / name).read_text("utf-8")
        return json.loads(text) if name.endswith(".json") else text


class Bench(Review):
    """A repository in which the freeze job runs after made-up intake and model jobs."""

    def target(self, *args: Any, **changes: Any) -> Modeled:
        made = self.checkout(*args)
        return Modeled(made.name, made.functions, root=made.root, commit=made.commit, **changes)

    def freeze(self, target: Modeled | CompiledTwice, claims: Sequence[Claim] | None, model: Model = Model(()), lean: Lean | None = None,
               *, rounds: Sequence[Mapping[str, str]] = (), modeled: bool = True, contracted: bool = True,
               others: Sequence[Listed] = (), choice: ContractChoice | None | str = "", own_runner: bool = False,
               **settings: Any) -> Outcome:
        """``others`` are more contracts of the same target. ``choice`` is made from all contracts unless given.

        A text is written as it is. ``own_runner`` leaves out ``lean``: the job starts Lean as in a real run.
        """
        lean = lean or Lean()
        documents: list[tuple[Artifact, str, bytes]] = []
        if claims is not None:
            documents.append((LEAN_CLAIM_SET, "lean-claim-set.json", _raw(claim_set(target, *claims).to_dict())))
        if contracted:
            documents.append((LEAN_COMPONENT_CONTRACT, "one/component-contract.json", _raw(target.contract.to_dict())))
        for number, other in enumerate(others):
            documents.append((LEAN_COMPONENT_CONTRACT, f"other-{number}/component-contract.json",
                              _raw(other.contract.to_dict())))
            if other.manifest is not None:
                documents.append((LEAN_MODEL_MANIFEST, f"other-{number}/model-manifest.json",
                                  _raw(other.manifest.to_dict())))
                documents += [(LEAN_MODEL_PACKAGE, f"other-{number}/{name.replace('.', '/')}.lean", text.encode())
                              for name, text in other.modules.items()]
        published = [*([target.contract] if contracted else []), *(row.contract for row in others)]
        if choice == "" and published:
            choice = choose_contracts(published, None)
        if isinstance(choice, ContractChoice):
            documents.append((LEAN_CONTRACT_CHOICE, "contract-choice.json", _raw(choice.to_dict())))
        elif choice:
            documents.append((LEAN_CONTRACT_CHOICE, "contract-choice.json", choice.encode()))
        documents.append((LEAN_SNAPSHOT_INVENTORY, "release/snapshot-inventory.json",
                          _raw(target.graph.inventory.to_dict())))
        if modeled and contracted:
            documents.append((LEAN_MODEL_MANIFEST, "one/model-manifest.json", _raw(target.manifest.to_dict())))
            documents += [(LEAN_MODEL_PACKAGE, f"one/{name.replace('.', '/')}.lean", text.encode())
                          for name, text in target.modules.items()]
        by_job: dict[str, list[tuple[Artifact, str, bytes]]] = {}
        for row in documents:
            by_job.setdefault(row[0].job, []).append(row)
        values = {JOB_ID: {"enabled": True, **settings},
                  LEAN_CLAIM_SET.job: {"enabled": True, "run_findings": True, "run_states": [], "lists": [],
                                       "sarif": []},
                  LEAN_MODEL_MANIFEST.job: {"enabled": True, "target": "demo", "previous_rounds": list(rounds)}}
        lines = ["[runtime]", 'runs_dir = "runs"', 'data_dir = "data"']
        for job_id in sorted({*by_job, *values}):
            lines += [f"[jobs.{job_id}]", f'name = "{job_id.removeprefix("job_")}"']
            if job_id in values:
                lines += [f"[jobs.{job_id}.settings]",
                          *(f"{name} = {toml(value)}" for name, value in values[job_id].items())]
        lines += [f"[jobs.{JOB_ID}.steps.publish]", "workers = 1", f"[jobs.{JOB_ID}.steps.publish.tasks.statements]", ""]
        config = self.root / "appsec-review.toml"
        config.write_text("\n".join(lines) + build_capture_toml(), encoding="utf-8")
        loaded = load_config(config)
        runner, run_id = JobRunner(loaded), None
        for job_id, rows in by_job.items():
            def publish(context: JobContext, rows: list[tuple[Artifact, str, bytes]] = rows) -> dict[str, Any]:
                for artifact, name, content in rows:
                    context.write_bytes(artifact, name, content)
                return {"terminal_status": "SUCCEEDED"}

            run_id = runner.run(Job(job_id, job_id.removeprefix("job_"), publish, target_access=TargetAccess.NONE,
                                    produces=tuple(dict.fromkeys(row[0] for row in rows))), run_id=run_id)["run_id"]
        job = build_job(infer=model, runner_factory=None if own_runner else lambda: lean, repository_root=self.root)
        outcome = runner.run(job, run_id=run_id, target_root=target.root,
                             source_fingerprint=target.snapshot.content_sha256 or "")
        folder = current_link_path(loaded.runtime.runs_dir / outcome["run_id"], JOB_ID) / "out"
        frozen = [FrozenProposition.from_mapping(row) for row in _documents(folder / LEAN_FROZEN_PROPOSITION.name)]
        unfrozen = [DeterminationResult.from_mapping(row) for row in _documents(folder / LEAN_UNFROZEN_RESULT.name)]
        items = _documents(folder / LEAN_FREEZE_ROUND_ITEMS.name)
        return Outcome(outcome["status"], FreezeRoundItems.from_mapping(items[0]) if items else None,
                       {row.claim.id: row for row in frozen}, {row.claim.id: row for row in unfrozen}, folder)


def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    """Copies the repository's guidance, schemas and tool catalog, and takes no turn in the host's queue for Lean."""
    root = Path(__file__).resolve().parents[3]
    for name in ("pipeline", "docs/schemas"):
        shutil.copytree(root / name, tmp_path / name)
    for file in (*(root / "containers").glob("*.toml"), *(root / "containers").glob("*/*/tool.toml")):
        copy = tmp_path / file.relative_to(root)
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(file, copy)
    monkeypatch.setattr(library, "lean_lock", nullcontext)
    return Bench(tmp_path)


def _raw(document: Mapping[str, Any]) -> bytes:
    return json.dumps(document).encode()


def _documents(folder: Path) -> list[dict[str, Any]]:
    return [json.loads(row.read_text("utf-8")) for row in sorted(folder.glob("*.json"))] if folder.is_dir() else []
