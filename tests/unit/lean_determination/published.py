"""Made-up saved runs for the reports, and the folders of a review run in which the report jobs look for them."""
from __future__ import annotations

import json
import os
from collections import Counter
from collections.abc import Collection, Mapping, Sequence
from dataclasses import asdict, dataclass, fields, replace
from functools import cached_property
from pathlib import Path
from typing import Any

from appsec_review.config import JobConfig
from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import LEAN_CLAIM_INTAKE, LEAN_ROUND_BUNDLE, LEAN_RUN_RECORD
from appsec_review.jobs.job_lean_claim_intake.job import RUN_SOURCE_ID
from appsec_review.jobs.job_lean_round_record.records import round_folder
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.bundle import save_bundle
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption
from appsec_review.lean.determination.dependencies import Grounds
from appsec_review.lean.determination.identity import Cost, Dependency, SourceLocation
from appsec_review.lean.determination.libraries import BundledLibrary, outside_id
from appsec_review.lean.determination.model import LinkedLibrary, ModelManifest, Package
from appsec_review.lean.determination.run_record import GapCount, JobState, SavedRound, save_run
from appsec_review.lean.determination.tracing import follow_claim
from appsec_review.observability import EventLog
from appsec_review.runtime import Job, JobContext
from appsec_review.runtime.artifacts import write_instance_status
from appsec_review.runtime.oom_guard import (
    FaultRecord,
    build_retry_fault_gap,
    synthesize_degraded_job_artifacts,
)
from appsec_review.storage import atomic_json

from .examples import (
    Target,
    claim,
    closed,
    confirmed,
    freeze,
    function,
    part_checks,
    refuted,
    removed,
    sha,
    shared,
)
from .runs import DONE, Decided, Run, after, make_run, no_contract


@dataclass(frozen=True)
class LibraryTarget(Target):
    """A target whose contract names copies of libraries in its repository, and whose build links others."""

    bundled: tuple[BundledLibrary, ...] = ()
    linked: tuple[LinkedLibrary, ...] = ()

    @cached_property
    def contract(self) -> ComponentContract:
        return closed(replace(super().contract, bundled=self.bundled))

    @cached_property
    def manifest(self) -> ModelManifest:
        return closed(replace(super().manifest, linked_libraries=self.linked))


def library_call(symbol: str, sha256: str | None) -> ExternalAssumption:
    """What the generator writes for a library function that no model has. ``sha256`` identifies the function's code."""
    return ExternalAssumption(
        outside_id("external", symbol), V.AssumptionKind.LIBRARY_BEHAVIOR, f"{symbol} works as documented.",
        V.Guarantor.LIBRARY, symbol, V.FormalRole.AMBIENT, None, V.AuthorKind.DETERMINISTIC, (),
        (Dependency(V.DependencyKind.LIBRARY, symbol, sha256),))


def with_shared_checks(run: Run, target: Target) -> Run:
    """The run with the checks that ``target``'s statements need in the other contracts, answered with yes."""
    ours = run.bundle(target.component)
    claims = {row.claim_id: row for row in ours.claims.claims}
    checks = {part.state.contract.ref.id: part_checks(part) for row in ours.propositions
              for part in Grounds.of(row, target.checked(claims[row.claim.id], row)).parts}
    bundles = tuple(replace(row, statement_checks=checks.get(row.contract_id, row.statement_checks))
                    for row in run.bundles)
    record = replace(run.saved.record, rounds=tuple(map(SavedRound.of, bundles)))
    return Run(replace(run.saved, record=record), bundles)


def small_run() -> Run:
    """``V-1`` is refuted with a fact that another contract keeps, and no contract covers ``V-2``."""
    target = shared()
    first, second = claim(target), claim(target, claim_id="V-2", title="Write past the end of the reply")
    fixed = freeze(target, first)
    return with_shared_checks(make_run(
        target, (first, second), (Decided(target, (refuted(target, first, fixed),), (fixed,)),
                                  Decided(target.beside[0])), (no_contract(second),)), target)


PNG = BundledLibrary("png", "1.6.2", "third_party/png", ("the release of 1.6.2",), ())
ZLIB = Package("zlib1g", "1:1.3", "pkg:deb/ubuntu/zlib1g@1.3")


def with_libraries(target: Target) -> LibraryTarget:
    """``read_u16`` calls png from the repository, zlib from the build image, and a function of unknown origin."""
    code = function("png_read", 1, "png", source_path=f"{PNG.path}/png.c")
    rows = {row.name: getattr(target, row.name) for row in fields(target)} | {
        "functions": (*target.functions, code),
        "beside": tuple(replace(row, functions=(*row.functions, code)) for row in target.beside)}
    body = Target(**rows).graph.digest(V.DependencyKind.FUNCTION_CLOSURE, "png_read")
    calls = {"uncompress": sha("libz"), "png_read": body, "mystery": None}
    rows["generated"] = tuple(("read_u16", library_call(*row)) for row in calls.items())
    return LibraryTarget(**rows, bundled=(PNG,),
                         linked=(LinkedLibrary("/usr/lib/libz.so.1", sha("libz"), ZLIB, ("uncompress",)),))


def _with_old_parser() -> tuple[Target, Claim, Run]:
    last = Target(name="zero").changed("mid", function("old_parse", 61, "old"))
    old = supplied(last, "V-3", "Old parser reads past the end of a name", SourceLocation(
        "src/packet.cpp", 62, None, None, "old_parse", sha("old line")))
    return last, old, make_run(last, (old,), (), (no_contract(old),))


def full_run() -> Run:
    """An incomplete run with every outcome, which follows ``run_before()``.

    ``V-1`` is refuted, ``V-2`` confirmed and the code of ``V-3`` is gone. ``V-4`` to ``V-7`` are undecided,
    two of them for the same reason.
    """
    last, old, before = _with_old_parser()
    target = with_libraries(shared())
    gone = follow_claim(old, last.graph, target.graph).claim
    script = SourceLocation("deploy/run.py", 3, None, None, None, sha("script"))
    loose = (supplied(target, "V-4", "The deploy script trusts a file name", script),
             supplied(target, "V-5", "The deploy script writes a token to its log", script))
    first, second, untested, failed = claim(target), *(supplied(target, *row) for row in (
        ("V-2", "Read past the end of a short reply"), ("V-6", "Length is read twice"),
        ("V-7", "Buffer is used after it was freed")))
    one, two = freeze(target, first), freeze(target, second)
    buffers = target.beside[0]
    decided = (
        Decided(target, (refuted(target, first, one), confirmed(target, second, two), undecided(
            untested, V.UndecidedReason.CORRESPONDENCE_MISSING, "No comparison ran for parse.",
            contract=target.contract.ref)), (one, two)),
        Decided(buffers, (undecided(failed, V.UndecidedReason.TOOL_FAILURE, "The Lean container ended early.",
                                    contract=buffers.contract.ref),)))
    jobs = (JobState("job_lean_correspondence", ProducerStatus.COMPLETED_WITH_GAPS,
                     (GapCount(GapCode.PRODUCER_REPORTED_GAP, 1),), (), Cost(wall_ms=1000)), DONE)
    return with_shared_checks(make_run(
        target, (first, second, gone, *loose, untested, failed), decided,
        (after(removed(target, old, last), before), *map(no_contract, loose)), before, jobs=jobs), target)


def run_before() -> Run:
    return _with_old_parser()[2]


def supplied(target: Target, name: str, title: str, *places: SourceLocation) -> Claim:
    row = claim(target, claim_id=name, source_finding_id=name, title=title)
    return replace(row, locations=places).with_gaps() if places else row


def intake(run: Run, findings: Mapping[str, Sequence[str]], rejected: Collection[str] = ()) -> dict[str, Any]:
    """The parts of the intake record that the reports read. ``findings`` has the claims made from each finding
    and ``rejected`` the findings that the review rejected."""
    claims, earlier = run.saved.claims, run.saved.record.previous_run
    of = {claim_id: finding for finding, claim_ids in findings.items() for claim_id in claim_ids}
    left_out = Counter(row.source_id for row in claims.excluded)
    return {
        "run_id": run.saved.record.run_id, "target": claims.target, "snapshot": asdict(run.saved.record.snapshot),
        "claim_set": {"id": claims.claim_set_id, "sha256": claims.identity_sha256},
        "previous_rounds": [], "previous_run": asdict(earlier) if earlier else None,
        "sources": [{"source_id": row.source_id, "records": row.records, "excluded": left_out[row.source_id]}
                    for row in claims.sources], "claims": [
        {"claim_id": row.claim_id, "source_id": RUN_SOURCE_ID if row.claim_id in of else row.source_id,
         "reported": {"claim_id": row.claim_id, "source_finding_id": of.get(row.claim_id, row.source_finding_id),
                      "upstream_state": "contradicted" if of.get(row.claim_id) in rejected else row.upstream_state,
                      "locations": [asdict(place) for place in row.locations]}}
        for row in claims.claims]}


def publish(run_root: Path, run: Run, findings: Mapping[str, Sequence[str]], before: Run | None = None,
            rejected: Collection[str] = ()) -> Path:
    """Returns the folder of the attempt that has the run record. ``before`` is the run that ``run`` follows."""
    saved = _attempt(run_root, LEAN_RUN_RECORD.job)
    save_run(saved / LEAN_RUN_RECORD.name, run.saved, run.bundles, before.parts if before else ())
    for bundle in run.bundles:
        save_bundle(saved / LEAN_ROUND_BUNDLE.name / round_folder(bundle.contract_id), bundle)
    _publish_intake(run_root, intake(run, findings, rejected))
    return saved


def publish_without_decisions(run_root: Path, run: Run, status: ProducerStatus | None,
                              gaps: Sequence[tuple[str, str]] = ()) -> None:
    """The same findings in a run that saved no decision. Without ``status`` the job that saves them never ended.

    ``gaps`` has the scope and the reason of each gap of that job.
    """
    if status:
        folder = _attempt(run_root, LEAN_RUN_RECORD.job, status).parent
        (folder / "gaps.jsonl").write_text("".join(json.dumps(producer_gap(
            GapCode.INPUT_UNAVAILABLE, reason, unit_id="made.up", scope_id=scope)) + "\n"
            for scope, reason in gaps), encoding="utf-8")
    _publish_intake(run_root, intake(run, {}))


def publish_failed_twice(run_root: Path, job: Job, message: str) -> None:
    """What the runtime leaves of a job that failed twice under Dagster: its message and placeholders."""
    attempt = _attempt(run_root, job.job_id, ProducerStatus.COMPLETED_WITH_GAPS).parent
    fault = FaultRecord("worker_crash", 1, None, message, 0, None, None)
    gap = build_retry_fault_gap(job_id=job.job_id, unit_id=job.units[0].unit_id, first_fault=fault, second_fault=fault)
    (attempt / "gaps.jsonl").write_text(json.dumps(gap) + "\n", encoding="utf-8")
    synthesize_degraded_job_artifacts(job, JobContext(
        run_root.name, attempt.name, "unit", run_root, run_root, attempt, run_root / "metadata", {},
        JobConfig(job.job_id, job.name, 1, None, {}, {}), EventLog(attempt / "events.jsonl")), [gap])


def _publish_intake(run_root: Path, record: Mapping[str, Any]) -> None:
    atomic_json(_attempt(run_root, LEAN_CLAIM_INTAKE.job) / LEAN_CLAIM_INTAKE.name / LEAN_CLAIM_INTAKE.pattern, record)


def _attempt(run_root: Path, job: str, status: ProducerStatus = ProducerStatus.SUCCEEDED) -> Path:
    folder = run_root / "jobs" / job / "default/attempt_0001/out"
    folder.mkdir(parents=True)
    os.symlink("attempt_0001", folder.parents[1] / "current")
    write_instance_status(folder.parent, run_id=run_root.name, job_id=job, instance="default",
                          attempt_id="attempt_0001", terminal_status=status.value,
                          started_at="2030-01-01T00:00:00Z", completed_at="2030-01-01T00:01:00Z", duration_ms=60_000)
    return folder
