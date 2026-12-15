"""Focused unit tests for cumulative transcript byte ceiling in review cells and peak-token recording replay."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import shutil
from typing import Any

import pytest

from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.inference.errors import ExecutionLimit
from appsec_review.inference.recording import (
    MODE_ENVIRONMENT,
    RECORDINGS,
    REPLAY_ENVIRONMENT,
    recorded,
    unit_scope,
)
from appsec_review.inference.request import review_prompt_metrics
from appsec_review.inference.usage import attach_peak_tokens
from appsec_review.review import hunter_activity
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import (
    TRANSCRIPT_BUDGET_NOTE,
    TURN_SCHEMA,
    CellSpec,
    reuse_or_run,
    run_cell,
)
from appsec_review.review.models import CellStatus, GapClass, Lane, Role
from appsec_review.storage import file_sha256

MANIFEST = "1" * 64
LEAD = "asr:tool_observation:" + "c" * 64
SPANS = tuple(f"asr:source_span:{idx:064x}" for idx in range(1, 30))


class TwentyFiveKilobyteCore:
    """Retrieval double returning ~25 KB scoped payloads per find/read_excerpt call."""

    manifest_sha256 = MANIFEST

    def __init__(self, *, payload_bytes: int = 25_000) -> None:
        self.payload_bytes = payload_bytes
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _envelope(self, tool: str, results: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": tool,
            "run_id": "2026-12-15-0001",
            "index_manifest": {"schema": "x", "sha256": MANIFEST, "content_sha256": "2" * 64},
            "indexes": [],
            "results": results,
            "pagination": {"next_cursor": None},
            "coverage_gaps": [],
            "truncated": False,
            "duration_ms": 1,
        }

    def find(self, **parameters: Any) -> dict[str, Any]:
        idx = len(self.calls)
        self.calls.append(("find", dict(parameters)))
        ident = parameters.get("identity") or SPANS[idx % len(SPANS)]
        return self._envelope(
            "find",
            [
                {
                    "identity": ident,
                    "kind": "source_span",
                    "name": f"fn_{idx}",
                    "index": "source",
                    "shard_id": "default",
                    "location": {"path": f"src/mod_{idx}.cpp", "start_line": 1, "end_line": 120},
                    "payload": {"detail": "F" * self.payload_bytes},
                }
            ],
        )

    def read_excerpt(self, **parameters: Any) -> dict[str, Any]:
        idx = len(self.calls)
        self.calls.append(("read_excerpt", dict(parameters)))
        ident = parameters["identity"]
        line = "int step = buf[idx]; // " + ("E" * 100)
        lines_needed = max(1, self.payload_bytes // (len(line) + 1))
        excerpt = "\n".join(line for _ in range(lines_needed))
        return self._envelope(
            "read_excerpt",
            [
                {
                    "identity": ident,
                    "kind": "source_span",
                    "index": "source",
                    "shard_id": "default",
                    "excerpt_start_line": 1,
                    "excerpt_end_line": lines_needed,
                    "excerpt": excerpt,
                }
            ],
        )


def _cell_spec(
    *,
    max_input_tokens: int = 50_000,
    role: Role = Role.HYPOTHESIS_HUNTER,
    provider: str = "copilot-sdk",
    guidance_text: str = "Bounded cell governing rules.",
    task_input: dict[str, Any] | None = None,
) -> CellSpec:
    return CellSpec(
        manifest_sha256=MANIFEST,
        lane=Lane.HUNT,
        package_id="pkg-transcript-cap",
        package_sha256="3" * 64,
        claim_id=None,
        role=role,
        persona="native_memory_safety",
        stack_profile="c_cpp",
        strategy="sink_up",
        task="hunt/sink_up",
        task_input=task_input if task_input is not None else {"lead": LEAD},
        round=0,
        round_delta_sha256=None,
        evidence_set=(LEAD,),
        guidance_bundle_sha256="4" * 64,
        guidance_text=guidance_text,
        provider=provider,
        model="gpt-5.4",
        reasoning="high",
        max_input_tokens=max_input_tokens,
        max_output_tokens=8_000,
        timeout_seconds=60,
        output_schema="appsec-review/red-discovery-result/1",
        validator_version="fixture/1",
    )


def _capability(
    *,
    role: Role = Role.HYPOTHESIS_HUNTER,
    max_turns: int = 4,
    max_queries: int = 32,
    max_result_bytes: int | None = 65_536,
) -> CellCapability:
    return CellCapability.issue(
        run_id="2026-12-15-0001",
        manifest_sha256=MANIFEST,
        package_id="pkg-transcript-cap",
        package_sha256="3" * 64,
        role=role,
        round=0,
        tools=("find", "read_excerpt"),
        indexes=("source",),
        entities=(LEAD, *SPANS),
        max_queries=max_queries,
        max_turns=max_turns,
        page_size=20,
        max_depth=3,
        max_result_bytes=max_result_bytes,
    )


def _final_payload(*entities: str) -> dict[str, Any]:
    return {
        "schema": "appsec-review/red-discovery-result/1",
        "package": {"basis_sha256": MANIFEST},
        "role": "hypothesis_hunter",
        "round_id": "0",
        "result_status": "completed",
        "lead_accounting": [],
        "proposals": [
            {
                "local_id": "p1",
                "statement": "Unchecked length write",
                "entities": list(entities),
            }
        ],
        "proof_obligations": [],
        "taint_paths": [],
        "chain_seeds": [],
        "evidence_refs": [{"entity_id": ent} for ent in entities],
        "evidence_requests": [],
        "gaps": [],
    }


def test_turn1_batch_24x25kb_halts_at_transcript_ceiling_and_succeeds_with_final(
    tmp_path: Path,
) -> None:
    core = TwentyFiveKilobyteCore(payload_bytes=25_000)
    spec = _cell_spec(max_input_tokens=50_000)
    cap = _capability(max_turns=4, max_queries=32, max_result_bytes=65_536)

    batch_requests = [
        (
            {"tool": "find", "parameters": {"identity": SPANS[i], "limit": 1}}
            if i % 2 == 0
            else {"tool": "read_excerpt", "parameters": {"identity": SPANS[i]}}
        )
        for i in range(24)
    ]

    dispatched_requests: list[ReviewModelRequest] = []
    dispatched_token_estimates: list[int] = []

    def predispatch_enforcing_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        metrics = review_prompt_metrics(req)
        prompt_bytes = int(metrics["prompt_bytes"])
        # Enforce both the 4-byte/token estimator and dense 3-byte/token JSON tokenization pre-dispatch.
        dense_estimated_tokens = (prompt_bytes + 2) // 3
        four_byte_estimated_tokens = (prompt_bytes + 3) // 4
        if four_byte_estimated_tokens > req.max_input_tokens or dense_estimated_tokens > req.max_input_tokens:
            raise ExecutionLimit("model_token_cap")
        dispatched_requests.append(req)
        dispatched_token_estimates.append(dense_estimated_tokens)
        if not req.transcript:
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "retrieve", "requests": batch_requests},
                input_tokens=four_byte_estimated_tokens,
                output_tokens=300,
                served_model=req.model,
                served_provider=req.provider,
            )
        app_turn = req.transcript[-1]
        assert app_turn["final_required"] is True
        ok_ids = [
            row["identity"]
            for resp in app_turn["responses"]
            if resp["status"] == "ok"
            for row in resp.get("results", ())
        ]
        assert ok_ids
        return ModelResult(
            {"schema": TURN_SCHEMA, "action": "final", "result": _final_payload(ok_ids[0], LEAD)},
            input_tokens=four_byte_estimated_tokens,
            output_tokens=250,
            served_model=req.model,
            served_provider=req.provider,
        )

    receipts_root = tmp_path / "cells"
    outcome = run_cell(
        spec,
        infer=predispatch_enforcing_infer,
        core=core,
        capability=cap,
        receipts_root=receipts_root,
        validate_final=lambda doc: [] if isinstance(doc.get("proposals"), list) else ["missing proposals"],
        max_attempts=2,
    )

    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.result is not None
    assert len(outcome.result["proposals"]) == 1
    assert len(dispatched_requests) == 2

    # Only the safe prefix executed against RetrievalCore; the rest were short-circuited before SQLite I/O.
    executed_count = len(core.calls)
    assert 3 <= executed_count < 10
    assert outcome.counts["queries"] == executed_count

    turn2_req = dispatched_requests[1]
    turn2_metrics = review_prompt_metrics(turn2_req)
    turn2_four_byte_tokens = (int(turn2_metrics["prompt_bytes"]) + 3) // 4
    assert turn2_four_byte_tokens < 40_000
    assert dispatched_token_estimates[1] < 50_000

    app_turn = turn2_req.transcript[-1]
    assert app_turn["final_required"] is True
    assert app_turn["min_requests_this_turn"] == 0
    assert app_turn["max_requests_this_turn"] == 0
    assert app_turn["transcript_budget_note"] == TRANSCRIPT_BUDGET_NOTE
    assert len(app_turn["responses"]) == 24

    executed_resps = app_turn["responses"][:executed_count]
    skipped_resps = app_turn["responses"][executed_count:]
    assert all(r["status"] == "ok" and len(r["results"]) == 1 for r in executed_resps)
    assert len(skipped_resps) == 24 - executed_count
    assert all(
        r["status"] == "skipped"
        and r["code"] == "transcript_budget_reached"
        and r["reason"] == TRANSCRIPT_BUDGET_NOTE
        and r["counted_as_query"] is False
        and r["results"] == []
        for r in skipped_resps
    )

    assert any(
        gap.gap_class is GapClass.BUDGET_GAP and "transcript_budget_reached" in gap.reason
        for gap in outcome.gaps
    )

    receipt_path = outcome.receipt_paths[-1]
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["status"] == "succeeded"
    retrievals = receipt["turns"][0]["retrievals"]
    assert len(retrievals) == 24
    assert [r["status"] for r in retrievals] == (
        ["executed"] * executed_count + ["skipped"] * (24 - executed_count)
    )
    assert all(r["reason"] == TRANSCRIPT_BUDGET_NOTE for r in retrievals[executed_count:])

    # Verify HYPOTHESIS_HUNTER activity projection validates every executed + skipped return cleanly.
    events = hunter_activity.attempt_events(
        receipt,
        {"path": receipt_path.name, "sha256": file_sha256(receipt_path)},
    )
    return_events = [e for e in events if e["event"] == "requested_returned"]
    assert len(return_events) == 24
    assert all(e["delivery"] == "included" and e["included_in_turn"] == 2 for e in return_events)

    # Verify own-receipt reuse accepts the succeeded receipt without calling infer again.
    reused = reuse_or_run(
        spec,
        infer=lambda *_a, **_kw: pytest.fail("reused cell must not invoke infer"),
        core=core,
        capability=cap,
        receipts_root=receipts_root,
        validate_final=lambda doc: [] if isinstance(doc.get("proposals"), list) else ["missing proposals"],
    )
    assert reused.reused is True
    assert reused.result == outcome.result


def test_multi_turn_cumulative_transcript_ceiling_halts_second_retrieve_turn_cleanly(
    tmp_path: Path,
) -> None:
    core = TwentyFiveKilobyteCore(payload_bytes=25_000)
    spec = _cell_spec(max_input_tokens=50_000, role=Role.INDEPENDENT_VERIFIER)
    cap = _capability(role=Role.INDEPENDENT_VERIFIER, max_turns=4, max_queries=32, max_result_bytes=65_536)

    seen_requests: list[ReviewModelRequest] = []

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        prompt_bytes = int(review_prompt_metrics(req)["prompt_bytes"])
        if (prompt_bytes + 2) // 3 > req.max_input_tokens:
            raise ExecutionLimit("model_token_cap")
        seen_requests.append(req)
        turn_idx = len(seen_requests)
        if turn_idx == 1:
            # 2 x 25 KB (~50 KB) stays below the ceiling on Turn 1 so Turn 2 may still retrieve.
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [
                        {"tool": "find", "parameters": {"identity": SPANS[0], "limit": 1}},
                        {"tool": "read_excerpt", "parameters": {"identity": SPANS[1]}},
                    ],
                },
                input_tokens=(prompt_bytes + 3) // 4,
                output_tokens=100,
            )
        if turn_idx == 2:
            assert req.transcript[-1]["final_required"] is False
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [
                        {"tool": "read_excerpt", "parameters": {"identity": SPANS[i]}}
                        for i in range(2, 12)
                    ],
                },
                input_tokens=(prompt_bytes + 3) // 4,
                output_tokens=150,
            )
        assert req.transcript[-1]["final_required"] is True
        return ModelResult(
            {"schema": TURN_SCHEMA, "action": "final", "result": {"verified": True, "cites": [SPANS[0], SPANS[2]]}},
            input_tokens=(prompt_bytes + 3) // 4,
            output_tokens=120,
        )

    outcome = run_cell(
        spec,
        infer=infer,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "cells",
        validate_final=lambda _doc: [],
    )
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.result == {"verified": True, "cites": [SPANS[0], SPANS[2]]}
    assert len(seen_requests) == 3
    assert 3 <= len(core.calls) < 12


def test_genuine_single_turn_oversize_initial_prompt_fails_pre_dispatch_with_cell_budget_exceeded(
    tmp_path: Path,
) -> None:
    core = TwentyFiveKilobyteCore()
    oversize_spec = _cell_spec(
        max_input_tokens=50_000,
        task_input={"lead": LEAD, "oversize_inline_context": "X" * 240_000},
    )
    cap = _capability(max_turns=4, max_queries=8)

    infer_calls = 0

    def predispatch_enforcing_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        nonlocal infer_calls
        infer_calls += 1
        prompt_bytes = int(review_prompt_metrics(req)["prompt_bytes"])
        if (prompt_bytes + 3) // 4 > req.max_input_tokens:
            # Raise pre-dispatch before any model response exists (served_model=None).
            raise ExecutionLimit("model_token_cap")
        return ModelResult({"schema": TURN_SCHEMA, "action": "final", "result": _final_payload(LEAD)}, 100, 20)

    outcome = run_cell(
        oversize_spec,
        infer=predispatch_enforcing_infer,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "cells",
        validate_final=lambda _doc: [],
        max_attempts=3,
        retry_on_timeout=True,
    )

    assert infer_calls == 1
    assert core.calls == []
    assert outcome.record.status is CellStatus.TIMED_OUT
    assert outcome.result is None
    assert outcome.counts["attempts"] == 1
    assert [(g.gap_class, g.reason) for g in outcome.gaps] == [
        (GapClass.BUDGET_GAP, "cell_budget_exceeded:cell_token_cap")
    ]
    receipt = json.loads(outcome.receipt_paths[0].read_text(encoding="utf-8"))
    assert receipt["reason"] == "cell_budget_exceeded:cell_token_cap"
    assert receipt["turns"][0]["execution"]["served_model"] is None
    assert receipt["turns"][0]["execution"]["failure_code"] == "model_token_cap"


def test_synthetic_small_max_input_tokens_and_peak_token_recording_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Synthetic small max_input_tokens (2,000 and 4,096) with a 3 KB guidance prompt does not starve normal retrievals.
    small_core = TwentyFiveKilobyteCore(payload_bytes=120)
    for synthetic_cap in (2_000, 4_096):
        spec = _cell_spec(
            max_input_tokens=synthetic_cap,
            role=Role.INDEPENDENT_VERIFIER,
            guidance_text="G" * 3_000,
        )
        cap = _capability(role=Role.INDEPENDENT_VERIFIER, max_turns=3, max_queries=4, max_result_bytes=4_096)
        turns = [
            {
                "action": "retrieve",
                "requests": [
                    {"tool": "find", "parameters": {"identity": SPANS[0], "limit": 1}},
                    {"tool": "find", "parameters": {"identity": SPANS[1], "limit": 1}},
                ],
            },
            {"action": "final", "result": {"ok": True, "cites": [SPANS[0], SPANS[1]]}},
        ]
        outcome = run_cell(
            spec,
            infer=lambda req, *, timeout_seconds, _t=turns: ModelResult(
                {"schema": req.schema, **_t.pop(0)},
                input_tokens=100,
                output_tokens=20,
            ),
            core=small_core,
            capability=cap,
            receipts_root=tmp_path / f"small-{synthetic_cap}",
            validate_final=lambda _doc: [],
        )
        assert outcome.record.status is CellStatus.SUCCEEDED
        assert outcome.gaps == ()
        assert outcome.counts["queries"] == 2

    # 2. Recorded ModelResult carrying peak_input_tokens and peak_output_tokens round-trips through replay cleanly.
    record_root = tmp_path / "rec-run"
    replay_root = tmp_path / "rep-run"
    replay_copy = tmp_path / "rec-copy"
    spec = _cell_spec(max_input_tokens=32_000, role=Role.INDEPENDENT_VERIFIER)
    cap = _capability(role=Role.INDEPENDENT_VERIFIER, max_turns=2, max_queries=2)

    def live_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        base = ModelResult(
            {"schema": req.schema, "action": "final", "result": {"ok": True, "cites": [LEAD]}},
            input_tokens=1_200,
            output_tokens=450,
            served_model=req.model,
            served_provider=req.provider,
            peak_input_tokens=900,
        )
        return attach_peak_tokens(base, peak_input_tokens=900, peak_output_tokens=320)

    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with unit_scope(run_root=record_root, job_id="job_inference_security_review", repository_root=None, target_root=None):
        recorded_outcome = run_cell(
            spec,
            infer=recorded(live_infer),
            core=small_core,
            capability=cap,
            receipts_root=record_root / "cells",
            validate_final=lambda _doc: [],
        )
    assert recorded_outcome.record.status is CellStatus.SUCCEEDED

    shutil.copytree(record_root / RECORDINGS, replay_copy)
    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(replay_copy))
    with unit_scope(run_root=replay_root, job_id="job_inference_security_review", repository_root=None, target_root=None):
        replayed_outcome = run_cell(
            replace(spec),
            infer=recorded(lambda *_a, **_kw: pytest.fail("replay must not call live provider")),
            core=small_core,
            capability=cap,
            receipts_root=replay_root / "cells",
            validate_final=lambda _doc: [],
        )
    assert replayed_outcome.record.status is CellStatus.SUCCEEDED
    assert replayed_outcome.result == recorded_outcome.result
    assert replayed_outcome.counts["input_tokens"] == 0
    assert replayed_outcome.counts["output_tokens"] == 0
