"""What the job that proves facts and the job that decides claims have in common.

Both read the same inputs, search for proofs with the same settings and the same model, and keep the
same kind of record of it.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import time
from typing import Any, Protocol

from appsec_review.guidance.compose import pin_bundle
from appsec_review.inference import Infer
from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import Artifact
from appsec_review.jobs.job_lean_proposition_freeze.inputs import load_claims, load_contracts
from appsec_review.jobs.job_lean_statement_check.asking import Checker
from appsec_review.jobs.job_lean_statement_check.failure_classes import configured as failure_reader
from appsec_review.jobs.job_lean_statement_check.settings import JOB_ID as CHECK_JOB_ID, StatementCheckSettings
from appsec_review.lean.asking import recorded
from appsec_review.lean.determination.claims import ClaimSet
from appsec_review.lean.determination.counterexample import Budget
from appsec_review.lean.determination.facts import FactProof
from appsec_review.lean.determination.identity import Tool
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.statement_check import checking_agents
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.storage.atomic import canonical_json_sha256

from .inputs import Ground, Inputs, load_inputs
from .measure import Meter, Preparation, added_up
from .outside_answers import AnswerChecker
from .proving import Limits, ProofSearch, ProofWriter
from .records import RoundItems
from .settings import JOB_ID as SEARCH_JOB_ID, DeterminationSettings
from .tools import TOOL_IO

_LONGEST_GAP = 480


class Toolbox(Protocol):
    """What ``Workshop`` offers to these jobs."""

    def proof_checker(self) -> Tool: ...
    def tools(self, ground: Ground) -> Any: ...
    def compiled_models(self) -> Mapping[str, Any]: ...
    def close(self) -> None: ...


OpenToolbox = Callable[[UnitContext, Mapping[str, Any], Budget, Meter], Toolbox]


class Limited(Protocol):
    """The settings that each of the two jobs has for itself."""

    enabled: bool
    workers: int
    total_seconds: int


class RunStore:
    """Keeps what was asked, answered and run, for later measurement."""

    def __init__(self, job: JobContext) -> None:
        self.job, self.artifact = job, TOOL_IO[job.config.job_id]

    def text(self, name: str, text: str) -> None:
        self.job.write_text(self.artifact, name, text)

    def files(self, folder: str, root: Path, paths: Iterable[Path]) -> None:
        for path in dict.fromkeys(paths):
            self.job.write_bytes(self.artifact, f"{folder}/{path.relative_to(root).as_posix()}", path.read_bytes())

    def document(self, name: str, document: Mapping[str, Any]) -> str:
        path = self.job.write_json(self.artifact, name, document)
        return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass(frozen=True, slots=True)
class Stage:
    """Everything that a job works with. ``deadline`` is a time of ``time.monotonic``.

    ``ask_about`` puts a question about an outside function to the checking agent.
    """

    unit: UnitContext
    inputs: Inputs
    tools: Mapping[str, Any]
    search: ProofSearch
    store: RunStore
    meter: Meter
    preparation: Preparation
    settings_sha256: str
    workers: int
    deadline: float
    ask_about: AnswerChecker

    @property
    def job(self) -> JobContext:
        return self.unit.job

    def head(self) -> tuple[Any, ...]:
        """The fields that ``RoundItems`` has for both jobs, in its order."""
        inputs = self.inputs
        contracts = [*(row.component.contract for row in inputs.grounds.values()), *inputs.unmodeled]
        return (self.job.run_id, inputs.claims.ref,
                tuple(row.ref for row in sorted(contracts, key=lambda row: row.contract_id)),
                tuple(row.component.manifest.ref for row in inputs.grounds.values()),
                tuple(row.round_id for row in inputs.rounds), self.settings_sha256, *added_up(self.preparation.done))

    def lost(self) -> list[tuple[GapCode, str, str]]:
        """A gap for everything that both jobs had to do without."""
        inputs = self.inputs
        rows = [(row.contract_id, f"no model of {row.contract_id} was published") for row in inputs.unmodeled]
        rows += [(name, f"the models of {name} were not compared with the compiled code, so no claim about it can be "
                        "refuted or confirmed")
                 for name, row in inputs.grounds.items() if not row.compared]
        rows += [(row.scope, row.text[:_LONGEST_GAP]) for row in inputs.lost]
        return [(GapCode.INPUT_UNAVAILABLE, *row) for row in rows]

    def sources(self, rows: Iterable[DeterminationResult | FactProof]) -> dict[str, bytes]:
        """The text of every proof that one of these records names."""
        known: dict[str, bytes] = {}
        for earlier in self.inputs.rounds:
            known.update(getattr(earlier.bundle, "sources", {}))
        known.update(self.search.sources)
        return {key: known[key] for row in rows if row.proof is not None for key in row.proof.source_sha256s}


#: Returns the round items, what could not be examined, and numbers for the result of the job.
Work = Callable[[Stage], tuple[Mapping[str, Any], Sequence[Any], Mapping[str, Any]]]


def _prepare(unit: UnitContext, own: Limited, resolved: Mapping[str, Any], claims: ClaimSet, infer: Infer,
             toolbox: Toolbox, meter: Meter, started: float) -> Stage:
    job, repository_root, run_root = unit.job, Path(unit.job.repository_root), Path(unit.job.run_root)
    settings, infer = _search_settings(resolved), recorded(infer, unit)
    writer = ProofWriter(repository_root, run_root, settings, infer, job.config.job_id)
    settings_sha256 = settings.search_sha256(writer.guidance_sha256, writer.fixed_text.sha256, writer.fallback_models)
    preparation = Preparation(meter)
    checking = StatementCheckSettings.from_mapping(resolved["jobs"][CHECK_JOB_ID]["settings"])
    checker = Checker.configured(checking, repository_root)
    pin_bundle(run_root, checker.bundle)
    inputs = load_inputs(job, claims, proof_checker=lambda: preparation(toolbox.proof_checker),
                         statement_checkers=checking_agents(checker.agent, failure_reader(checking, repository_root).agent),
                         settings_sha256=settings_sha256)
    tools = {name: toolbox.tools(ground) for name, ground in inputs.grounds.items()}
    store = RunStore(job)
    search = ProofSearch(tools, writer, store, meter, Limits(settings.tries_per_function, settings.proof_seconds))
    return Stage(unit, inputs, tools, search, store, meter, preparation, settings_sha256, own.workers,
                 started + own.total_seconds,
                 AnswerChecker(checker, job.target_root, checking.max_source_characters, infer, run_root, store))


def _search_settings(resolved: Mapping[str, Any]) -> DeterminationSettings:
    """Both jobs search alike, so that what one of them tried in vain is not tried again by the other."""
    return DeterminationSettings.from_mapping(resolved["jobs"][SEARCH_JOB_ID]["settings"])


def unit_work(read_settings: Callable[[Mapping[str, Any]], Limited], work: Work, infer: Infer,
              open_toolbox: OpenToolbox) -> Callable[[UnitContext], Mapping[str, Any]]:
    def run(unit: UnitContext) -> Mapping[str, Any]:
        started, job = time.monotonic(), unit.job
        if not load_contracts(job):
            return {"terminal_status": ProducerStatus.NOT_APPLICABLE.value, "sha256": None, "gaps": []}
        claims = load_claims(job)
        if claims is None:
            return {"terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value, "sha256": None, "gaps": [
                producer_gap(GapCode.INPUT_UNAVAILABLE, "no claim set was published, so there is nothing to decide",
                             unit_id=unit.unit_id)]}
        resolved, meter = configuration_snapshot(job.run_root, job.resolved_config_sha256).document, Meter()
        toolbox = open_toolbox(unit, resolved, _search_settings(resolved).budget, meter)
        try:
            document, gaps, numbers = work(_prepare(
                unit, read_settings(job.config.settings), resolved, claims, infer, toolbox, meter, started))
            compiled = toolbox.compiled_models()
        finally:
            toolbox.close()
        return {"terminal_status": (ProducerStatus.COMPLETED_WITH_GAPS if gaps else ProducerStatus.SUCCEEDED).value,
                "sha256": canonical_json_sha256(document), "compiled_models": compiled, **numbers, "gaps": list(gaps)}
    return run


def job_status(_: JobContext, result: Mapping[str, Any]) -> Mapping[str, Any]:
    """The unit executor reports a target without a component contract as a success."""
    status = {row.get("terminal_status") for row in result.get("outputs", {}).values()}
    nothing = ProducerStatus.NOT_APPLICABLE.value
    return {**result, "terminal_status": nothing} if status == {nothing} else result


def configured(job_id: str, topology: Mapping[str, tuple[str, ...]],
               read_settings: Callable[[Mapping[str, Any]], Limited]) -> Callable[[JobContext, Any], None]:
    """An input validator: the job is on and has the tasks it knows."""
    def validate(context: JobContext, _result: Mapping[str, Any] | None) -> None:
        if not read_settings(context.config.settings).enabled:
            raise ValueError(f"{job_id} is disabled")
        if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != topology:
            raise ValueError(f"{job_id} task configuration mismatch")
    return validate


def published(context: JobContext, artifact: Artifact, kind: Any) -> dict[Any, Any]:
    """Every published record of one kind by its reference."""
    records = {}
    for path in sorted(context.output_dir(artifact).glob("*.json")):
        record = kind.from_mapping(json.loads(path.read_bytes()))
        if path.stem != record.ref.sha256:
            raise ValueError(f"{path.name} is not named after its record")
        records[record.ref] = record
    return records


def published_items(context: JobContext, result: Mapping[str, Any] | None, unit_id: str, artifact: Artifact,
                    kind: type[RoundItems], records: Sequence[Mapping[Any, Any]]) -> tuple[Any, ClaimSet] | None:
    """The round items as they were written, with the claims of the run. Null when the job had nothing to do."""
    if result is None:
        raise ValueError("the job reported no result")
    expected = result["outputs"][unit_id]["sha256"]
    if expected is None:
        if any(records):
            raise ValueError("records were published without round items")
        return None
    document = json.loads(context.output_file(artifact, artifact.pattern).read_bytes())
    if canonical_json_sha256(document) != expected:
        raise ValueError("the round items changed after they were written")
    items, claims = kind.from_mapping(document), load_claims(context)
    if items.run_id != context.run_id or claims is None or items.claim_set != claims.ref:
        raise ValueError("the round items belong to another run or claim set")
    return items, claims


def require_sources(context: JobContext, artifact: Artifact, rows: Iterable[DeterminationResult | FactProof]) -> None:
    named = {key for row in rows if row.proof is not None for key in row.proof.source_sha256s}
    if named != {path.stem for path in context.output_dir(artifact).glob("*.lean")}:
        raise ValueError("the published proofs are not those that the records name")
