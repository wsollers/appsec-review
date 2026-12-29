"""``job_source_only_judgment``: one agent judges each finding from its text and the source alone.

The answer is recorded beside the review's own verification and changes nothing. What the review
concluded is written to a file of its own that only the publishing step opens, so the step that
talks to the model has nothing to leak.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict
import json
from pathlib import Path
import threading
from typing import Any

from appsec_review.guidance.workers import publish_worker_guidance
from appsec_review.inference import Infer
from appsec_review.config.limits import AUTO
from appsec_review.inference.execution import CallContext
from appsec_review.inference.response_remediation import resolve_response_remediation_attempts
from appsec_review.inference.usage import total_reported
from appsec_review.interchange import GapCode, ProducerStatus
from appsec_review.jobs.accepted_review import SOURCE_CONTEXT_ARTIFACTS, dedup_artifacts
from appsec_review.jobs.artifacts import (
    CLAIM_LEDGER, INDEPENDENT_CLUB_VERIFICATION, ISSUE_GATE, REVIEW_ACCEPTED_SCOPE, SCORES_AND_FINDINGS,
    SOURCE_ONLY_JUDGMENT_SUMMARY, SOURCE_ONLY_JUDGMENTS,
)
from appsec_review.jobs.job_lean_finding_verification.candidates import run_relative_ref
from appsec_review.jobs.source_only_view import SUMMARY_SCHEMA
from appsec_review.lean.fault_barrier import (
    record_lean_gap as record_gap, safe_item_call, wrap_non_halting_job, wrap_non_halting_unit,
)
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import iter_instance_gaps
from appsec_review.runtime.capacity import CapacityExecutor, model_slots, slots_for
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import JobContext
from appsec_review.storage import atomic_json

from .findings import load_findings
from .judge import RECORD_SCHEMA, VERDICTS, Guidance, judge_finding
from .settings import JOB_ID, SourceOnlyJudgmentSettings
from .source_reader import SourceTree, open_source_tree

JOB_SCHEMA = "appsec-review/source-only-judgment-job/1"
SUMMARY_FILENAME = "summary.json"
WORKER = "source_only_judge"
LOAD, JUDGE, PUBLISH = "load.select_findings", "judge.judge_findings", "acceptance.publish_handoff"

CONSUMES = dedup_artifacts(*SOURCE_CONTEXT_ARTIFACTS, REVIEW_ACCEPTED_SCOPE, CLAIM_LEDGER,
                           INDEPENDENT_CLUB_VERIFICATION, SCORES_AND_FINDINGS, ISSUE_GATE)
PRODUCES = (SOURCE_ONLY_JUDGMENT_SUMMARY, SOURCE_ONLY_JUDGMENTS)

#: What the review's own states say about the question this job asks. Any other state leaves it open.
REVIEW_SAYS = {
    "supported": "real", "confirmed": "real",
    "contradicted": "not_real", "not_reachable": "not_real",
    "not_exploitable_in_observed_configuration": "not_real",
}


def compare(verdict: str | None, ledger_state: str | None, club_state: str | None) -> dict[str, str | None]:
    """The review's state beside the source-only verdict, and whether they say the same."""
    source, state = next(
        ((name, value) for name, value in (("claim_ledger", ledger_state), ("club_verification", club_state))
         if value in REVIEW_SAYS),
        ("claim_ledger", ledger_state) if ledger_state else ("club_verification", club_state))
    review = REVIEW_SAYS.get(state or "")
    if verdict is None:
        outcome = "no_verdict"
    elif review is None or verdict == "cannot_tell":
        outcome = "not_comparable"
    else:
        outcome = "agree" if verdict == review else "differ"
    return {"review_state": state, "review_state_from": source if state else None, "review_says": review,
            "comparison": outcome}


def _settings(job: JobContext) -> SourceOnlyJudgmentSettings:
    return SourceOnlyJudgmentSettings.from_mapping(job.config.settings)


def _read(job: JobContext, reference: Any) -> dict[str, Any]:
    if not isinstance(reference, Mapping):
        return {}
    value = json.loads((Path(job.run_root) / str(reference["path"])).read_text(encoding="utf-8"))
    return value if isinstance(value, dict) else {}


def _gaps(job: JobContext) -> list[str]:
    job.close_gap_streams()
    found = [str(getattr(gap, "reason", None) or getattr(gap, "message", None) or gap)
             for gap in iter_instance_gaps(job.attempt_root)]
    return list(dict.fromkeys(found))


def _load(unit: UnitContext) -> dict[str, Any]:
    """Write what the agent may see and what the review concluded into two separate files."""
    job, gaps = unit.job, []

    def gap(message: str) -> None:
        gaps.append(record_gap(job, message, unit_id=LOAD, code=GapCode.INPUT_UNAVAILABLE))

    if not _settings(job).enabled:
        return {"enabled": False, "findings": 0, "terminal_status": ProducerStatus.NOT_APPLICABLE.value}
    findings, left_out = load_findings(job, gap)
    if not findings and not left_out and not _published(job):
        gap("the review published no claims, so there was no finding to judge")
    briefs, states = unit.unit_root / "briefs.json", unit.unit_root / "review-states.json"
    atomic_json(briefs, {"findings": [{"claim_id": item.claim_id, "brief": item.brief} for item in findings]})
    atomic_json(states, {"left_out": left_out, "states": {
        item.claim_id: {"ledger_state": item.ledger_state, "club_state": item.club_state,
                        "withheld_terms": item.withheld_terms} for item in findings}})
    return {"enabled": True, "findings": len(findings), "artifact": run_relative_ref(job.run_root, briefs),
            "review_states": run_relative_ref(job.run_root, states), "terminal_status": _status(bool(gaps))}


def _status(gaps: bool) -> str:
    """The gaps themselves are recorded where they happen; repeated in a unit's result they would count twice."""
    return (ProducerStatus.COMPLETED_WITH_GAPS if gaps else ProducerStatus.SUCCEEDED).value


def _published(job: JobContext) -> bool:
    try:
        return bool(job.inputs(CLAIM_LEDGER))
    except FileNotFoundError:
        return False


class _Outage:
    """Stops asking once the model has been out of reach for many findings in a row."""

    def __init__(self, limit: int) -> None:
        self.limit, self._row, self._lock = limit, 0, threading.Lock()

    def seen(self, record: Mapping[str, Any]) -> None:
        code = (record.get("gap") or {}).get("code")
        with self._lock:
            self._row = self._row + 1 if code in ("provider_error", "timeout") else 0

    @property
    def stopped(self) -> bool:
        with self._lock:
            return self._row >= self.limit


def _unjudged(claim_id: str, brief: Mapping[str, Any], settings: SourceOnlyJudgmentSettings,
              code: str, message: str) -> dict[str, Any]:
    return {
        "schema": RECORD_SCHEMA, "claim_id": claim_id, "status": "gap", "verdict": None, "reason": "", "places": [],
        "missing": "", "gap": {"code": code, "message": message[:480]}, "brief": dict(brief),
        "model": {"requested_provider": settings.model.provider, "requested_model": settings.model.model,
                  "answered_provider": None, "answered_model": None, "refusal_fallback": None},
        "usage": {"calls": 0, "input_tokens": None, "output_tokens": None, "elapsed_ms": 0, "model_ms": None},
        "work": {"turns": 0, "requests": [], "denied_requests": 0, "source_shown": []}, "receipts": []}


def _judge(unit: UnitContext, *, infer: Infer | None, repository_root: Path) -> dict[str, Any]:
    job, settings = unit.job, _settings(unit.job)
    findings = _read(job, unit.output(LOAD).get("artifact")).get("findings") or []
    if not findings:
        return {"records": [], "terminal_status": ProducerStatus.NOT_APPLICABLE.value}
    tree = open_source_tree(job)
    missing = None
    if tree is None:
        missing = ("source_unavailable", "the run has no readable target source")
    elif infer is None:
        missing = ("provider_error", "the run has no model")
    guidance = None
    if missing is None:
        guidance = Guidance(*publish_worker_guidance(repository_root, job.run_root, WORKER,
                                                     model=asdict(settings.model)))
    repairs = resolve_response_remediation_attempts(settings=job.config.settings, run_root=job.run_root)
    together = (max(8, model_slots(0, len(findings))) if settings.parallel_findings == AUTO
                else settings.parallel_findings)
    outage = _Outage(2 * together)
    context = CallContext(Path(job.run_root), job.run_id, JOB_ID, job.attempt_id, step_id="judge",
                          task_id="judge_findings")

    def one(position: int, row: Mapping[str, Any]) -> dict[str, Any]:
        claim_id, brief = str(row["claim_id"]), row["brief"]
        if missing is not None:
            return _unjudged(claim_id, brief, settings, *missing)
        if outage.stopped:
            return _unjudged(claim_id, brief, settings, "not_asked",
                             "the model could not be reached for many findings in a row")
        assert isinstance(tree, SourceTree) and guidance is not None and infer is not None
        record = judge_finding(claim_id, brief, tree=tree, settings=settings, guidance=guidance, infer=infer,
                               context=context, cell_id=f"finding-{position:04d}", repairs=repairs)
        outage.seen(record)
        return record

    def guarded(position: int, row: Mapping[str, Any]) -> dict[str, Any]:
        claim_id = str(row["claim_id"])
        return safe_item_call(
            one, position, row, job_ctx=job, unit_id=JUDGE, item_id=claim_id,
            on_fault=lambda reason: {**_unjudged(claim_id, row["brief"], settings, "internal_error", reason),
                                     "gap_recorded": True})

    with CapacityExecutor(slots_for(settings.parallel_findings), thread_name_prefix="source-only") as pool:
        records = list(pool.map(guarded, range(1, len(findings) + 1), findings))
    references = []
    for position, record in enumerate(records, 1):
        if not record.pop("gap_recorded", False) and record["gap"] is not None:
            record_gap(job, f"finding {record['claim_id']} was not judged from the source: "
                            f"{record['gap']['message']}", unit_id=JUDGE, scope_id=record["claim_id"])
        path = job.write_json(SOURCE_ONLY_JUDGMENTS, f"finding-{position:04d}.json", record)
        references.append(run_relative_ref(job.run_root, path))
    return {"records": references, "terminal_status": _status(any(record["gap"] for record in records))}


def _row(record: Mapping[str, Any], reference: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "claim_id": record["claim_id"], "statement": record["brief"].get("statement", ""),
        "weakness": record["brief"].get("weakness", ""), "verdict": record["verdict"], "reason": record["reason"],
        "places": record["places"], "missing": record["missing"], "gap": record["gap"],
        **compare(record["verdict"], state.get("ledger_state"), state.get("club_state")),
        "withheld_terms": int(state.get("withheld_terms") or 0), "model": record["model"],
        "usage": record["usage"], "record": dict(reference)}


def build_summary(job: JobContext, *, enabled: bool, rows: Sequence[Mapping[str, Any]] = (),
                  left_out: Mapping[str, int] | None = None, gaps: Sequence[str] = ()) -> dict[str, Any]:
    verdicts = Counter(row["verdict"] for row in rows if row["verdict"])
    outcomes = Counter(row["comparison"] for row in rows)
    status = "disabled" if not enabled else "degraded" if gaps else "completed" if rows else "not_applicable"
    model = _settings(job).model if enabled else None
    return {
        "schema": SUMMARY_SCHEMA, "run_id": job.run_id, "status": status,
        "note": ("Recorded only. Each verdict comes from the text of the finding and the source of the target, and "
                 "changed no finding."),
        "model": {"provider": model.provider, "model": model.model, "reasoning": model.reasoning} if model else None,
        "counts": {
            "findings": len(rows), "judged": sum(verdicts.values()),
            "gaps": sum(row["verdict"] is None for row in rows), **{name: verdicts[name] for name in VERDICTS},
            **{name: outcomes[name] for name in ("agree", "differ", "not_comparable")}},
        "gap_codes": dict(sorted(Counter(row["gap"]["code"] for row in rows if row["gap"]).items())),
        "not_judged_states": dict(left_out or {}),
        "answered_by": dict(sorted(Counter(
            str(row["model"]["answered_model"] or "unknown") for row in rows if row["verdict"]).items())),
        "usage": {
            "calls": sum(row["usage"]["calls"] for row in rows),
            **{name: total_reported([row["usage"][name] for row in rows if row["usage"]["calls"]])
               for name in ("input_tokens", "output_tokens", "model_ms")},
            "elapsed_ms": sum(row["usage"]["elapsed_ms"] for row in rows)},
        "findings": [dict(row) for row in rows], "gaps": list(gaps)}


def _write_summary(job: JobContext, document: Mapping[str, Any]) -> dict[str, str]:
    return run_relative_ref(job.run_root, job.write_json(SOURCE_ONLY_JUDGMENT_SUMMARY, SUMMARY_FILENAME, document))


def _publish(unit: UnitContext) -> dict[str, Any]:
    job = unit.job
    loaded, judged = unit.outputs.get(LOAD) or {}, unit.outputs.get(JUDGE) or {}
    enabled = loaded.get("enabled", True) is not False
    known = _read(job, loaded.get("review_states"))
    states = known.get("states") or {}
    rows = []
    for reference in judged.get("records") or ():
        record = _read(job, reference)
        rows.append(_row(record, reference, states.get(record["claim_id"]) or {}))
    document = build_summary(job, enabled=enabled, rows=rows, left_out=known.get("left_out"), gaps=_gaps(job))
    reference = _write_summary(job, document)
    job.events.write("SOURCE_ONLY_JUDGMENTS_PUBLISHED", status=document["status"], **document["counts"],
                     input_tokens=document["usage"]["input_tokens"], output_tokens=document["usage"]["output_tokens"],
                     elapsed_ms=document["usage"]["elapsed_ms"])
    terminal = {"disabled": ProducerStatus.NOT_APPLICABLE, "not_applicable": ProducerStatus.NOT_APPLICABLE,
                "degraded": ProducerStatus.COMPLETED_WITH_GAPS}.get(document["status"], ProducerStatus.SUCCEEDED)
    return {"schema": JOB_SCHEMA, "artifact": reference, "status": document["status"],
            "counts": document["counts"], "terminal_status": terminal.value}


def _degraded(job: JobContext, reason: str) -> dict[str, Any]:
    """A valid summary without verdicts, for a run in which the job itself failed."""
    gaps = list(dict.fromkeys([*_gaps(job), reason]))
    return {"artifact": _write_summary(job, build_summary(job, enabled=True, gaps=gaps)), "status": "degraded"}


def _finalize(job: JobContext, raw: Mapping[str, Any]) -> dict[str, Any]:
    result = dict(raw)
    published = (result.get("outputs") or {}).get(PUBLISH) if isinstance(result.get("outputs"), Mapping) else None
    gaps_seen = result.get("status") == ProducerStatus.COMPLETED_WITH_GAPS.value
    if not (job.output_dir(SOURCE_ONLY_JUDGMENT_SUMMARY) / SUMMARY_FILENAME).is_file():
        result.update(_degraded(job, "the job ended without a summary"))
        gaps_seen = True
    elif isinstance(published, Mapping):
        result["artifact"] = published.get("artifact")
        gaps_seen = gaps_seen or published.get("terminal_status") == ProducerStatus.COMPLETED_WITH_GAPS.value
    nothing = isinstance(published, Mapping) and published.get("terminal_status") == ProducerStatus.NOT_APPLICABLE.value
    terminal = (ProducerStatus.COMPLETED_WITH_GAPS if gaps_seen else
                ProducerStatus.NOT_APPLICABLE if nothing else ProducerStatus.SUCCEEDED).value
    return {**result, "schema": JOB_SCHEMA, "status": terminal, "terminal_status": terminal}


def build_job(*, infer: Infer | None = None, repository_root: Path | None = None) -> Job:
    def judge(unit: UnitContext) -> dict[str, Any]:
        return _judge(unit, infer=infer, repository_root=Path(repository_root or unit.job.repository_root).resolve())

    def unit(name: str, handler: Callable[[UnitContext], Mapping[str, Any]], fallback: Mapping[str, Any],
             *needs: str) -> Unit:
        return Unit(name, wrap_non_halting_unit(name, handler, fallback_factory=lambda _unit, _reason: dict(fallback)),
                    dependencies=needs)

    units = (
        unit(LOAD, _load, {"enabled": True, "findings": 0}),
        unit(JUDGE, judge, {"records": []}, LOAD),
        Unit(PUBLISH, wrap_non_halting_unit(PUBLISH, _publish, fallback_factory=lambda unit, reason: _degraded(
            unit.job, reason)), dependencies=(LOAD, JUDGE)),
    )
    return Job(
        job_id=JOB_ID, name="source_only_judgment",
        handler=wrap_non_halting_job(JOB_SCHEMA, UnitExecutor(units, workers=1).execute, fallback_publish=_degraded),
        produces=PRODUCES, consumes=CONSUMES, dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE, strict_gaps=True, schema_identity=JOB_SCHEMA, units=units,
        result_transform=_finalize)
