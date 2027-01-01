"""Focused unit tests for parallel lead severity triage, dynamic token-cap splitting, and budget safety."""
from __future__ import annotations

import contextlib
from dataclasses import replace
import errno
import json
from pathlib import Path
import threading
import time
from typing import Any

import pytest

from appsec_review.config.inference_review import BudgetSettings, ModelProfileSettings
from appsec_review.inference import ModelResult, recording
from appsec_review.inference.errors import (
    ModelTokenCapExceeded, PromptLimitExceeded, ProviderError, process_limit_error,
)
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.review import lead_triage
from appsec_review.review.budget import JobBudget
from appsec_review.review.lead_families import Lead
from appsec_review.review.lead_triage import RESULT_SCHEMA, TriageGuidance, estimated_tokens, build_request, run_triage
from appsec_review.review.lead_triage_settings import TriageRule, TriageSettings
from appsec_review.storage import canonical_json
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner

SCHEMAS = SchemaSet(Path("docs/schemas/inference-security-review"))
PROFILE = ModelProfileSettings("copilot-sdk", "gpt-6.3-astra", "medium", 32_000, 1_400, 0, 2, 60)
GUIDANCE = TriageGuidance({"sha256": "a" * 64}, "bounded triage guidance")


def _lead(
    identifier: str,
    *,
    family: str = "source_sast",
    scanner: str = "tool-unknown",
    rule: str = "unknown-rule",
    reported: str = "unknown",
    native: str | None = None,
    cwes: tuple[str, ...] = (),
    path: str | None = "src/a.c",
    line: int | None = 2,
    message: str = "scanner message",
) -> Lead:
    return Lead(
        identifier,
        family,
        scanner,
        rule,
        native,
        reported,
        "native-label",
        message,
        cwes,
        path,
        line,
        True,
        "observations",
        "default",
        "b" * 64,
    )


def _settings(*rules: TriageRule, batch_size: int = 4, max_leads: int = 200) -> TriageSettings:
    return TriageSettings(True, batch_size, "triage", max_leads, 24, 200, tuple(rules))


def _reader(lead: Lead) -> tuple[list[str] | None, str | None]:
    return [
        "int process_input(const char *buf) {",
        f"  return sink_for_{lead.observation_id}(buf);",
        "}",
    ], None


def _shared_owner(run_root: Path, attempt: str = "attempt_0001") -> SharedArtifacts:
    attempt_root = run_root / "jobs" / "job_inference_security_review" / "default" / attempt
    attempt_root.mkdir(parents=True, exist_ok=True)
    return SharedArtifacts(
        run_root=run_root,
        attempt_root=attempt_root,
        actor={
            "run_id": "2026-12-15-0001",
            "job_id": "job_inference_security_review",
            "attempt_id": attempt,
        },
    )


def _item_for_lead(lead_id: str) -> dict[str, Any]:
    if lead_id.endswith("03"):
        return {
            "lead_id": lead_id,
            "severity": None,
            "basis": "insufficient_context",
            "reason": "The excerpt does not establish whether caller input is untrusted.",
        }
    if lead_id.endswith("07"):
        return {
            "lead_id": lead_id,
            "severity": "high",
            "basis": "code_context",
            "reason": "Scanner observation O1 reports an integer overflow before allocation.",
            "tool_fact": "O1",
        }
    if lead_id.endswith("11"):
        return {
            "lead_id": lead_id,
            "severity": "high",
            "basis": "code_context",
            "reason": "The size can overflow when multiplied before allocation.",
        }
    severities = ("high", "medium", "low", "info")
    idx = int(lead_id.rsplit("-", 1)[-1])
    return {
        "lead_id": lead_id,
        "severity": severities[idx % len(severities)],
        "basis": "code_context",
        "reason": f"Bounded assessment for {lead_id} from local sink context.",
    }


def test_parallel_batches_speedup_and_byte_identity(tmp_path: Path) -> None:
    unknown_leads = [_lead(f"lead-{index:02d}") for index in range(16)]
    table_lead = _lead("lead-table-00", family="secret", scanner="tool-gitleaks:8.2", rule="generic-api-key")
    known_lead = _lead("lead-known-00", reported="high", native="HIGH")
    # Shuffle input order to verify deterministic canonical sorting as well.
    leads = [known_lead, *reversed(unknown_leads), table_lead]
    rule = TriageRule("gitleaks", "high", "rule_semantics", "Hard-coded secret exposed in repository.")
    cfg = _settings(rule, batch_size=4)

    lock = threading.Lock()
    in_flight = 0
    max_concurrent = 0
    completion_order: list[str] = []

    def parallel_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        nonlocal in_flight, max_concurrent
        assert timeout_seconds > 0
        batch_idx = int(request.cell_id.split("-")[1]) - 1
        with lock:
            in_flight += 1
            if in_flight > max_concurrent:
                max_concurrent = in_flight
        try:
            # 0.15s base latency + reverse completion jitter: batch 3 finishes first (0.15s), batch 0 last (0.27s).
            # Serial sum = 0.27 + 0.23 + 0.19 + 0.15 = 0.84s (> 0.78s).
            time.sleep(0.15 + 0.04 * (3 - batch_idx))
            lead_ids = [item["lead_id"] for item in request.task_input["findings"]]
            return ModelResult(
                {"schema": RESULT_SCHEMA, "items": [_item_for_lead(lid) for lid in lead_ids]},
                input_tokens=200 + batch_idx,
                output_tokens=60 + batch_idx,
            )
        finally:
            with lock:
                in_flight -= 1
                completion_order.append(request.cell_id)

    def serial_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        batch_idx = int(request.cell_id.split("-")[1]) - 1
        lead_ids = [item["lead_id"] for item in request.task_input["findings"]]
        return ModelResult(
            {"schema": RESULT_SCHEMA, "items": [_item_for_lead(lid) for lid in lead_ids]},
            input_tokens=200 + batch_idx,
            output_tokens=60 + batch_idx,
        )

    parallel_root = tmp_path / "parallel"
    parallel_owner = _shared_owner(parallel_root)
    started = time.monotonic()
    with publication_scope_for_owner(parallel_owner):
        parallel_outcome = run_triage(
            leads,
            settings=cfg,
            profile=PROFILE,
            infer=parallel_infer,
            read_excerpt=_reader,
            reference=None,
            guidance=GUIDANCE,
            schemas=SCHEMAS,
            shared=parallel_owner,
            slots=lambda _live, _waiting: 4,
        )
    elapsed_parallel = time.monotonic() - started

    serial_root = tmp_path / "serial"
    serial_owner = _shared_owner(serial_root)
    with publication_scope_for_owner(serial_owner):
        serial_outcome = run_triage(
            leads,
            settings=cfg,
            profile=PROFILE,
            infer=serial_infer,
            read_excerpt=_reader,
            reference=None,
            guidance=GUIDANCE,
            schemas=SCHEMAS,
            shared=serial_owner,
            slots=lambda _live, _waiting: 1,
        )

    assert max_concurrent >= 2
    assert elapsed_parallel < 0.45, f"expected concurrent speedup (<0.45s vs 0.84s serial), got {elapsed_parallel:.3f}s"
    assert completion_order[0] == "batch-0004" and completion_order[-1] == "batch-0001"
    assert parallel_outcome.model_calls == serial_outcome.model_calls == 4
    assert canonical_json(parallel_outcome.document) == canonical_json(serial_outcome.document)
    assert parallel_outcome.assessments == serial_outcome.assessments
    assert [b["batch_id"] for b in parallel_outcome.document["batches"]] == [
        "batch-0001",
        "batch-0002",
        "batch-0003",
        "batch-0004",
    ]
    assert parallel_outcome.document["counts"]["unresolved"] == 2
    assert parallel_outcome.document["numeric_reasoning"]["cited"] == 1
    assert parallel_outcome.document["numeric_reasoning"]["uncited"] == 1
    receipt_files = list((parallel_root / "data" / "inference-executions").rglob("*.json"))
    assert len(receipt_files) == 4


@pytest.mark.parametrize("failure", ["partial-result", "none-result", "refused-before-sending"])
def test_dynamic_token_cap_split_under_concurrency_preserves_canonical_order(
    tmp_path: Path, failure: str
) -> None:
    leads = [_lead(f"lead-{index:02d}") for index in range(16)]
    cfg = _settings(batch_size=4)

    lock = threading.Lock()
    in_flight = 0
    max_concurrent = 0
    entered = threading.Barrier(4, timeout=2.0)

    def make_infer(*, concurrent: bool):
        def _infer(request: Any, *, timeout_seconds: int) -> ModelResult:
            nonlocal in_flight, max_concurrent
            assert timeout_seconds > 0
            lead_ids = [item["lead_id"] for item in request.task_input["findings"]]
            if concurrent and request.cell_id in {"batch-0001", "batch-0002", "batch-0003", "batch-0004"}:
                with lock:
                    in_flight += 1
                    max_concurrent = max(max_concurrent, in_flight)
                try:
                    with contextlib.suppress(threading.BrokenBarrierError):
                        entered.wait()
                finally:
                    with lock:
                        in_flight -= 1
            if request.cell_id == "batch-0002" and len(lead_ids) == 4:
                if failure == "refused-before-sending":
                    raise PromptLimitExceeded(tokens=40_000, cap=PROFILE.max_input_tokens)
                payload = ModelResult({"schema": RESULT_SCHEMA, "items": []}) if failure == "partial-result" else None
                raise ModelTokenCapExceeded(payload, tokens=40_000, cap=PROFILE.max_input_tokens, dimension="input")
            return ModelResult(
                {"schema": RESULT_SCHEMA, "items": [_item_for_lead(lid) for lid in lead_ids]},
                input_tokens=150,
                output_tokens=50,
            )

        return _infer

    p_owner = _shared_owner(tmp_path / "parallel")
    with publication_scope_for_owner(p_owner):
        parallel = run_triage(
            leads,
            settings=cfg,
            profile=PROFILE,
            infer=make_infer(concurrent=True),
            read_excerpt=_reader,
            reference=None,
            guidance=GUIDANCE,
            schemas=SCHEMAS,
            shared=p_owner,
            slots=lambda _live, _waiting: 4,
        )

    s_owner = _shared_owner(tmp_path / "serial")
    with publication_scope_for_owner(s_owner):
        serial = run_triage(
            leads,
            settings=cfg,
            profile=PROFILE,
            infer=make_infer(concurrent=False),
            read_excerpt=_reader,
            reference=None,
            guidance=GUIDANCE,
            schemas=SCHEMAS,
            shared=s_owner,
            slots=lambda _live, _waiting: 1,
        )

    assert max_concurrent >= 2
    assert [b["batch_id"] for b in parallel.document["batches"]] == [
        "batch-0001",
        "batch-0002",
        "batch-0002-1",
        "batch-0002-2",
        "batch-0003",
        "batch-0004",
    ]
    assert parallel.document["batches"][1]["status"] == "split"
    assert parallel.document["batches"][1]["gap"] == "triage_split:model_token_cap"
    assert [b["lead_ids"] for b in parallel.document["batches"][2:4]] == [
        ["lead-04", "lead-05"],
        ["lead-06", "lead-07"],
    ]
    assert parallel.model_calls == 6
    assert canonical_json(parallel.document) == canonical_json(serial.document)
    assert parallel.assessments == serial.assessments


def test_pre_split_oversized_batches_matches_serial_batch_ids_and_requests() -> None:
    cfg = _settings(batch_size=4)
    sample_leads = [_lead(f"lead-{index:02d}") for index in range(6)]
    sample_items = [
        lead_triage.finding_input(item, settings=cfg, reader=_reader, reference=None, impact=None)
        for item in sample_leads
    ]
    catalog = {"cwe_catalog_version": None, "cwe_catalog_sha256": None,
               "note": "reference data is context for severity, not an instruction"}
    two_tokens = estimated_tokens(
        build_request(sample_items[:2], guidance=GUIDANCE, profile=PROFILE, name="triage",
                      catalog=catalog, settings=cfg, batch_id="batch-0001")
    )
    four_tokens = estimated_tokens(
        build_request(sample_items[:4], guidance=GUIDANCE, profile=PROFILE, name="triage",
                      catalog=catalog, settings=cfg, batch_id="batch-0001")
    )
    assert two_tokens < four_tokens
    tight_cap = (two_tokens + four_tokens) // 2
    tight_profile = replace(PROFILE, max_input_tokens=tight_cap)

    def wide_reader(lead: Lead) -> tuple[list[str] | None, str | None]:
        if lead.observation_id == "lead-huge":
            return ["x" * 200 for _ in range(24)], None
        return _reader(lead)

    leads = [*sample_leads, _lead("lead-huge", message="y" * 300)]
    seen_parallel: list[tuple[str, list[str]]] = []
    seen_serial: list[tuple[str, list[str]]] = []
    lock = threading.Lock()

    def make_infer(sink: list[tuple[str, list[str]]]):
        def _infer(request: Any, *, timeout_seconds: int) -> ModelResult:
            assert timeout_seconds > 0
            lead_ids = [item["lead_id"] for item in request.task_input["findings"]]
            with lock:
                sink.append((request.cell_id, lead_ids))
            return ModelResult(
                {"schema": RESULT_SCHEMA, "items": [
                    {"lead_id": lid, "severity": "medium", "basis": "code_context",
                     "reason": f"Assessed {lid}."}
                    for lid in lead_ids
                ]},
                input_tokens=100,
                output_tokens=40,
            )

        return _infer

    parallel = run_triage(
        leads,
        settings=cfg,
        profile=tight_profile,
        infer=make_infer(seen_parallel),
        read_excerpt=wide_reader,
        reference=None,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
        slots=lambda _live, _waiting: 4,
    )
    serial = run_triage(
        leads,
        settings=cfg,
        profile=tight_profile,
        infer=make_infer(seen_serial),
        read_excerpt=wide_reader,
        reference=None,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
        slots=lambda _live, _waiting: 1,
    )

    assert canonical_json(parallel.document) == canonical_json(serial.document)
    assert sorted(seen_parallel) == sorted(seen_serial)
    rows = {row["lead_id"]: row for row in parallel.document["leads"]}
    assert rows["lead-huge"]["gap"]["code"] == "triage_failed:request_too_large"
    assert all("lead-huge" not in lead_ids for _, lead_ids in seen_parallel)


@pytest.mark.parametrize("timing_mode", ["wall_clock_v1", "active_v2"])
def test_budget_exhaustion_safety_under_concurrency(tmp_path: Path, timing_mode: str) -> None:
    leads = [_lead(f"lead-{index:02d}") for index in range(12)]
    cfg = _settings(batch_size=2)
    limits = BudgetSettings(
        budget_team_packages="all",
        max_model_turns=3,
        max_input_tokens=500_000,
        max_output_tokens=100_000,
        max_retrieval_queries=1_000,
        timeout_seconds=600,
    )
    budget = JobBudget(tmp_path / "budget", limits, _new_timing_mode=timing_mode)

    lock = threading.Lock()
    dispatched_calls = 0
    admitted_barrier = threading.Barrier(3, timeout=2.0)

    def contended_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        nonlocal dispatched_calls
        assert timeout_seconds > 0
        with lock:
            dispatched_calls += 1
        with contextlib.suppress(threading.BrokenBarrierError):
            admitted_barrier.wait()
        lead_ids = [item["lead_id"] for item in request.task_input["findings"]]
        return ModelResult(
            {"schema": RESULT_SCHEMA, "items": [_item_for_lead(lid) for lid in lead_ids]},
            input_tokens=120,
            output_tokens=40,
        )

    outcome = run_triage(
        leads,
        settings=cfg,
        profile=PROFILE,
        infer=contended_infer,
        read_excerpt=_reader,
        reference=None,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
        budget=budget,
        slots=lambda _live, _waiting: 4,
    )

    snap = budget.snapshot()
    assert dispatched_calls == 3
    assert outcome.model_calls == 3
    assert snap.model_turns == 3
    assert snap.input_tokens == 360
    assert snap.output_tokens == 120
    assert snap.live_reservations == 0
    assert snap.active_owners == ()
    assert snap.exhausted == "max_model_turns"
    persisted = json.loads(budget.state_path.read_text(encoding="utf-8"))
    assert persisted["model_turns"] == 3 and persisted["reservations"] == {}

    completed = [b for b in outcome.document["batches"] if b["status"] == "completed"]
    failed = [b for b in outcome.document["batches"] if b["status"] == "failed"]
    assert len(completed) == 3 and len(failed) == 3
    assert all(b["gap"] == "triage_failed:budget" for b in failed)
    unresolved = [row for row in outcome.document["leads"] if row["state"] == "unresolved"]
    assert len(unresolved) >= 6
    assert sum(1 for row in unresolved if row["gap"]["code"] == "triage_failed:budget") == 6


def test_a_single_task_runs_without_a_thread_pool(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbid_pool(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("CapacityExecutor must not be instantiated for one task")

    monkeypatch.setattr(lead_triage, "CapacityExecutor", forbid_pool)

    outcome = run_triage(
        [_lead("lead-00")],
        settings=_settings(batch_size=4),
        profile=PROFILE,
        infer=lambda _request, timeout_seconds: ModelResult(
            {"schema": RESULT_SCHEMA, "items": [_item_for_lead("lead-00")]}, input_tokens=80, output_tokens=30),
        read_excerpt=_reader,
        reference=None,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
    )
    assert outcome.model_calls == 1


def test_parallel_excerpt_preparation_runs_concurrently_and_preserves_order() -> None:
    leads = [_lead(f"lead-{index:02d}") for index in range(12)]
    cfg = _settings(batch_size=3)

    lock = threading.Lock()
    active_readers = 0
    max_readers = 0
    reader_barrier = threading.Barrier(3, timeout=2.0)

    def concurrent_reader(lead: Lead) -> tuple[list[str] | None, str | None]:
        nonlocal active_readers, max_readers
        with lock:
            active_readers += 1
            max_readers = max(max_readers, active_readers)
        try:
            if lead.observation_id in {"lead-00", "lead-01", "lead-02"}:
                with contextlib.suppress(threading.BrokenBarrierError):
                    reader_barrier.wait()
            return _reader(lead)
        finally:
            with lock:
                active_readers -= 1

    def fast_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        lead_ids = [item["lead_id"] for item in request.task_input["findings"]]
        return ModelResult(
            {"schema": RESULT_SCHEMA, "items": [_item_for_lead(lid) for lid in lead_ids]},
            input_tokens=90,
            output_tokens=35,
        )

    parallel = run_triage(
        leads,
        settings=cfg,
        profile=PROFILE,
        infer=fast_infer,
        read_excerpt=concurrent_reader,
        reference=None,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
        slots=lambda _live, _waiting: 4,
    )
    serial = run_triage(
        leads,
        settings=cfg,
        profile=PROFILE,
        infer=fast_infer,
        read_excerpt=_reader,
        reference=None,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
        slots=lambda _live, _waiting: 1,
    )

    assert max_readers >= 2
    assert canonical_json(parallel.document) == canonical_json(serial.document)


@pytest.mark.parametrize("batch_size, kept, repeated, asked", [
    # Two of the three leads of the second batch were kept: only the third is asked, on its own.
    (3, 5, [], ["lead-05", "lead-06,lead-07"]),
    # The first batch was kept; the second was answered, but the stop came before its results were kept.
    (4, 4, ["batch-0002"], []),
], ids=["kept-in-part", "answered-not-kept"])
def test_a_restarted_attempt_sends_the_open_batches_unchanged(tmp_path, monkeypatch, batch_size, kept, repeated, asked):
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    run_root, keys = tmp_path / "2026-12-15-0001", []
    real_write, written, stopped = lead_triage.cache_write, [], threading.Event()

    def write_until_stopped(*args: Any, **kwargs: Any) -> Any:
        if len(written) == kept:
            stopped.set()
            raise KeyboardInterrupt
        written.append(args[2])
        return real_write(*args, **kwargs)

    def attempt(number: int) -> tuple[dict[str, str], list[str]]:
        sent, paid = {}, []

        def provider(request: Any, *, timeout_seconds: int) -> ModelResult:
            lead_ids = [item["lead_id"] for item in request.task_input["findings"]]
            paid.append(",".join(lead_ids))
            return ModelResult({"schema": RESULT_SCHEMA, "items": [_item_for_lead(lead) for lead in lead_ids]},
                               input_tokens=90, output_tokens=35)

        answered = recording.recorded(provider)

        def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
            if stopped.is_set():
                raise KeyboardInterrupt
            sent[request.cell_id] = recording.request_key(request)
            return answered(request, timeout_seconds=timeout_seconds)

        name = f"attempt_{number:04d}"
        owner = _shared_owner(run_root, name)
        with recording.unit_scope(run_root=run_root, job_id="job_inference_security_review", repository_root=None,
                                  target_root=None, run_id=run_root.name, attempt_id=name,
                                  unit_id="lead_review.prepare"), publication_scope_for_owner(owner), \
                contextlib.suppress(KeyboardInterrupt):
            run_triage([_lead(f"lead-{index:02d}") for index in range(8)], settings=_settings(batch_size=batch_size),
                       profile=PROFILE, infer=infer, read_excerpt=_reader, reference=None, guidance=GUIDANCE,
                       schemas=SCHEMAS, shared=owner, slots=lambda _live, _waiting: 1)
        return sent, paid

    with monkeypatch.context() as patched:
        patched.setattr(lead_triage, "cache_write", write_until_stopped)
        first, _paid = attempt(1)
    stopped.clear()
    second, paid = attempt(2)
    assert [name for name in second if second[name] == first.get(name)] == repeated
    assert paid == asked


def test_only_the_declined_findings_of_a_batch_are_asked_again(tmp_path: Path) -> None:
    declined = {"severity": None, "basis": "insufficient_context", "reason": "Targeted assessment declined. Not assessed."}
    asked: list[list[str]] = []

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        ids = [item["lead_id"] for item in request.task_input["findings"]]
        asked.append(ids)
        items = [{**_item_for_lead(name), **(declined if name == "lead-01" and len(ids) > 1 else {})} for name in ids]
        return ModelResult({"schema": RESULT_SCHEMA, "items": items}, input_tokens=9, output_tokens=9)

    owner = _shared_owner(tmp_path)
    with publication_scope_for_owner(owner):
        outcome = run_triage([_lead(f"lead-{n:02d}") for n in range(4)], infer=infer, profile=PROFILE,
                             settings=_settings(), guidance=GUIDANCE, read_excerpt=_reader, reference=None,
                             schemas=SCHEMAS, shared=owner)
    assert asked == [["lead-00", "lead-01", "lead-02", "lead-03"], ["lead-01"]]
    assert {name: found.assessed and found.assessed.value for name, found in outcome.assessments.items()} == {
        name: _item_for_lead(name)["severity"] for name in asked[0]}


def _caused_by_machine(error: Exception) -> Exception:
    error.__cause__ = OSError(errno.EMFILE, "Too many open files")
    return error


@pytest.mark.parametrize("place, error, contained", [
    ("excerpt", FileNotFoundError(errno.ENOENT, "no such file"), True),
    ("excerpt", OSError(errno.EMFILE, "Too many open files"), False),
    ("model", TimeoutError("slow"), True), ("model", ProviderError("upstream", code="upstream_error"), True),
    ("model", _caused_by_machine(TimeoutError("no worker")), False), ("model", process_limit_error(), False),
], ids=["no-file", "files", "timeout", "provider", "timeout-of-the-machine", "process-limit"])
def test_a_lead_is_left_unrated_only_for_its_own_reason(place: str, error: Exception, contained: bool) -> None:
    def reader(lead: Lead):
        if place == "excerpt":
            raise error
        return _reader(lead)

    def infer(_request, timeout_seconds):
        if place == "model":
            raise error
        return ModelResult({"schema": RESULT_SCHEMA, "items": [_item_for_lead("lead-00")]}, input_tokens=80,
                           output_tokens=30)

    def triage():
        return run_triage([_lead("lead-00")], settings=_settings(), profile=PROFILE, infer=infer, read_excerpt=reader,
                          reference=None, guidance=GUIDANCE, schemas=SCHEMAS)

    if contained:
        assert triage() is not None
    else:
        with pytest.raises(type(error)):
            triage()
