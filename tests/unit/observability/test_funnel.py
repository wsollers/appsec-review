"""Focused unit tests for observability/funnel.py and monitor.py funnel integration (Stream E Item 15)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.observability import (
    DEFAULT_MODEL_RATES_USD_PER_MILLION,
    EFFECTIVENESS_FUNNEL_SCHEMA,
    FUNNEL_COST_BASIS,
    FUNNEL_STAGE_ORDER,
    PipelineLog,
    compute_critical_path,
    compute_report_funnel,
    compute_run_funnel,
    estimate_model_costs,
    model_call_usd,
    render_funnel_markdown_section,
)
from appsec_review.observability import funnel as funnel_module
from appsec_review.observability.funnel import SCHEMA, inference_lane_costs, run_model_costs
from appsec_review.observability.monitor import poll_run, render_report
from appsec_review.observability.monitor_inputs import freeze_run_graph
from appsec_review.runtime.artifacts import (
    flip_current_symlink,
    instance_root,
    next_attempt_dir,
    write_instance_status,
)
from appsec_review.runtime.release import digest
from appsec_review.storage import atomic_json, canonical_json

T0 = datetime(2026, 12, 16, 2, 0, 0, tzinfo=timezone.utc)
DAGSTER_UUID = "22222222-3333-4444-8555-666666666666"


def _iso(offset_seconds: float) -> str:
    return (T0 + timedelta(seconds=offset_seconds)).isoformat()


def _write_completed_instance(
    run_root: Path,
    job_id: str,
    *,
    started_offset: float,
    duration_seconds: float,
    terminal_status: str = "SUCCEEDED",
    gap_reasons: tuple[str, ...] = (),
    counts: dict[str, int] | None = None,
    artifacts: dict[str, Any] | None = None,
) -> Path:
    inst_dir = instance_root(run_root, job_id, "default")
    attempt_id, attempt_dir = next_attempt_dir(inst_dir)
    if gap_reasons:
        gaps_lines = [
            json.dumps({
                "schema": "appsec-review/producer-gap/1",
                "gap_id": hashlib.sha256(f"{job_id}:{idx}:{r}".encode("utf-8")).hexdigest(),
                "code": "producer_reported_gap",
                "unit_id": "scan.main",
                "scope_id": None,
                "reason": r,
                "retryable": False,
                "evidence_refs": [],
            })
            for idx, r in enumerate(gap_reasons)
        ]
        (attempt_dir / "gaps.jsonl").write_text("\n".join(gaps_lines) + "\n", encoding="utf-8")
    else:
        (attempt_dir / "gaps.jsonl").write_bytes(b"")

    for rel_path, payload in (artifacts or {}).items():
        dest = attempt_dir / "out" / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(dest, payload)

    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id=attempt_id,
        terminal_status=terminal_status,
        started_at=_iso(started_offset),
        completed_at=_iso(started_offset + duration_seconds),
        duration_ms=int(round(duration_seconds * 1000)),
        gap_count=len(gap_reasons),
        counts=counts,
    )
    if terminal_status in {"SUCCEEDED", "COMPLETED_WITH_GAPS", "NOT_APPLICABLE"}:
        flip_current_symlink(inst_dir, attempt_id)
    return attempt_dir


def test_diamond_dag_critical_path_and_wall_clock_shares(tmp_path: Path) -> None:
    """Diamond DAG: job_intake (10s) -> job_fast (8s) | job_slow (40s) -> job_report (12s)."""
    run_root = tmp_path / "run-diamond"
    run_root.mkdir()
    _write_completed_instance(run_root, "job_review_intake", started_offset=0, duration_seconds=10.0)
    _write_completed_instance(run_root, "job_ci_configuration_analysis", started_offset=10, duration_seconds=8.0)
    _write_completed_instance(run_root, "job_codeql_analysis", started_offset=10, duration_seconds=40.0)
    _write_completed_instance(run_root, "job_final_report_publication", started_offset=50, duration_seconds=12.0)

    diamond_deps = {
        "job_review_intake": (),
        "job_ci_configuration_analysis": ("job_review_intake",),
        "job_codeql_analysis": ("job_review_intake",),
        "job_final_report_publication": ("job_ci_configuration_analysis", "job_codeql_analysis"),
    }
    funnel = compute_run_funnel(run_root, dependencies=diamond_deps)
    assert funnel["schema"] == SCHEMA == EFFECTIVENESS_FUNNEL_SCHEMA == "appsec-review/effectiveness-funnel/1"

    timing = funnel["timing"]
    assert timing["critical_path_jobs"] == [
        "job_review_intake",
        "job_codeql_analysis",
        "job_final_report_publication",
    ]
    assert timing["critical_path_seconds"] == 62.0
    assert timing["total_wall_clock_seconds"] == 62.0

    by_job = {row["job_id"]: row for row in timing["jobs"]}
    assert by_job["job_ci_configuration_analysis"]["on_critical_path"] is False
    assert by_job["job_ci_configuration_analysis"]["critical_path_share"] == 0.0
    assert by_job["job_ci_configuration_analysis"]["wall_clock_share"] == round(8.0 / 62.0, 4)

    assert by_job["job_codeql_analysis"]["on_critical_path"] is True
    assert by_job["job_codeql_analysis"]["critical_path_share"] == round(40.0 / 62.0, 4)
    assert by_job["job_codeql_analysis"]["wall_clock_share"] == round(40.0 / 62.0, 4)

    crit_sum = sum(row["critical_path_share"] for row in timing["jobs"])
    assert abs(crit_sum - 1.0) < 1e-3
    for row in timing["jobs"]:
        assert 0.0 <= row["critical_path_share"] <= 1.0
        assert 0.0 <= row["wall_clock_share"] <= 1.0


def test_rate_card_pricing_overrides_unpriced_models_and_cost_per_confirmed() -> None:
    for required_model in (
        "gemini-4-carbon",
        "gemini-4-neon",
        "gemini-4-hydrogen",
        "gpt-6.3-astra",
        "gpt-6.2-astra",
        "gpt-6.2-sol",
        "gpt-6.1-sol",
        "gpt-5.3-codex",
        "claude-opus-5-5",
        "claude-opus-5.5",
        "claude-sonnet-5-5",
        "claude-sonnet-5.5",
        "claude-haiku-5-5",
        "claude-haiku-4.5",
        "claude-fable-5-2",
    ):
        assert required_model in DEFAULT_MODEL_RATES_USD_PER_MILLION

    events = [
        # 1M input (of which 200k cached) + 100k output on gemini-4-carbon:
        # uncached = 800k * $4/M = $3.20; output = 100k * $20/M = $2.00; cache = 200k * $0.20/M = $0.04 -> $5.24
        {
            "event_type": "MODEL_CALL_COMPLETED",
            "sequence": 1,
            "run_id": "r1",
            "job_id": "job_inference_security_review",
            "attempt_id": "attempt_0001",
            "details": {
                "model_invocation_id": "inv-1",
                "provider": "copilot-sdk",
                "model": "gemini-4-carbon",
                "terminal_status": "SUCCEEDED",
                "execution_mode": "inference",
                "input_tokens": 1_000_000,
                "output_tokens": 100_000,
                "cache_tokens": 200_000,
            },
        },
        # Duplicate of inv-1 must be ignored
        {
            "event_type": "MODEL_CALL_COMPLETED",
            "sequence": 2,
            "run_id": "r1",
            "job_id": "job_inference_security_review",
            "attempt_id": "attempt_0001",
            "details": {
                "model_invocation_id": "inv-1",
                "provider": "copilot-sdk",
                "model": "gemini-4-carbon",
                "terminal_status": "SUCCEEDED",
                "execution_mode": "inference",
                "input_tokens": 1_000_000,
                "output_tokens": 100_000,
                "cache_tokens": 200_000,
            },
        },
        # Replay call must count as reused_calls, not dispatched_calls or USD
        {
            "event_type": "MODEL_CALL_COMPLETED",
            "sequence": 3,
            "run_id": "r1",
            "job_id": "job_inference_security_review",
            "attempt_id": "attempt_0001",
            "details": {
                "model_invocation_id": "inv-replay",
                "provider": "copilot-sdk",
                "model": "gpt-6.3-astra",
                "terminal_status": "REUSED",
                "execution_mode": "replay",
                "input_tokens": 500_000,
                "output_tokens": 50_000,
                "cache_tokens": 0,
            },
        },
        # Unknown model triggers unpriced_models
        {
            "event_type": "MODEL_CALL_COMPLETED",
            "sequence": 4,
            "run_id": "r1",
            "job_id": "job_poc_generation",
            "attempt_id": "attempt_0001",
            "details": {
                "model_invocation_id": "inv-unknown",
                "provider": "custom-prov",
                "model": "mystery-model-x9",
                "terminal_status": "SUCCEEDED",
                "execution_mode": "inference",
                "input_tokens": 500_000,
                "output_tokens": 50_000,
                "cache_tokens": 0,
            },
        },
    ]

    costs_unpriced = estimate_model_costs(events, confirmed_findings=2)
    assert costs_unpriced["cost_basis"] == FUNNEL_COST_BASIS == "rate_card_estimate_not_billing"
    assert costs_unpriced["dispatched_calls"] == 2
    assert costs_unpriced["reused_calls"] == 1
    assert costs_unpriced["input_tokens"] == 1_500_000
    assert costs_unpriced["output_tokens"] == 150_000
    assert costs_unpriced["cache_tokens"] == 200_000
    assert costs_unpriced["estimated_usd_cost"] == 5.24
    assert costs_unpriced["cost_per_confirmed_finding"] == round(5.24 / 2, 4)
    assert costs_unpriced["unpriced_models"] == ["mystery-model-x9"]
    assert costs_unpriced["pricing_complete"] is False

    # Zero confirmed findings -> cost_per_confirmed_finding is None
    assert estimate_model_costs(events, confirmed_findings=0)["cost_per_confirmed_finding"] is None
    assert estimate_model_costs(events, confirmed_findings=None)["cost_per_confirmed_finding"] is None

    # Supplying price_overrides prices mystery-model-x9 ($2/M in -> $1.00, $10/M out -> $0.50 => +$1.50 => $6.74)
    costs_overridden = estimate_model_costs(
        events,
        confirmed_findings=2,
        price_overrides={"mystery-model-x9": {"input": 2.0, "output": 10.0, "cache": 0.5}},
    )
    assert costs_overridden["unpriced_models"] == []
    assert costs_overridden["pricing_complete"] is True
    assert costs_overridden["estimated_usd_cost"] == 6.74
    assert costs_overridden["cost_per_confirmed_finding"] == round(6.74 / 2, 4)
    assert len(costs_overridden["by_model"]) == 2
    assert len(costs_overridden["by_job"]) == 2


@pytest.mark.parametrize("model, tokens, usd", [
    # The first paid reachability question: the old table made $0.0045 of it.
    ("gemini-4-hydrogen", {"input_tokens": 7_226, "output_tokens": 1_928}, "0.025299"),
    # Reads and writes are part of the input tokens; Anthropic's writes cost more than plain input.
    ("claude-haiku-5.5", {"input_tokens": 90_000, "output_tokens": 0, "cache_tokens": 40_000,
                          "cache_write_tokens": 50_000}, "0.00665"),
    # Without a published write price a written token costs what an input token costs.
    ("gemini-4-hydrogen", {"input_tokens": 100_000, "output_tokens": 0, "cache_write_tokens": 100_000}, "0.15"),
    ("claude-haiku-5.5", {"input_tokens": 100_000, "output_tokens": 1_000}, "0.0105"),
    ("claude-haiku-5.5", {"input_tokens": 100_001, "output_tokens": 1_000}, "0.0525005"),
    ("claude-haiku-5-5", {"input_tokens": 200_000, "output_tokens": 0, "cache_write_tokens": 200_000}, "0.125"),
    # Several requests in one call: the largest one decides which prices apply.
    ("claude-haiku-5.5", {"input_tokens": 200_000, "output_tokens": 0, "peak_input_tokens": 60_000}, "0.02"),
    ("gpt-6.3-astra", {"input_tokens": 272_001, "output_tokens": 1_000, "cache_tokens": 272_001}, "0.2776008"),
    ("mai-code-1.1-flash", {"input_tokens": 1, "output_tokens": 1}, None),
])
def test_a_call_costs_what_the_published_prices_say(model: str, tokens: dict[str, int], usd: str | None) -> None:
    assert model_call_usd("copilot-sdk", model, **tokens) == (None if usd is None else Decimal(usd))


def test_a_model_without_a_price_shows_as_no_price_and_not_as_zero(tmp_path: Path) -> None:
    log = PipelineLog(tmp_path)

    def call(invocation: str, step: str, model: str) -> tuple[dict[str, Any], str]:
        log.write("MODEL_CALL_COMPLETED", run_id=tmp_path.name, job_id="job_inference_security_review",
                  attempt_id="attempt_0001", step_id=step,
                  details={"model_invocation_id": invocation, "provider": "p", "model": model,
                           "terminal_status": "SUCCEEDED", "input_tokens": 1_000_000, "output_tokens": 0,
                           "cache_tokens": 0, "cache_write_tokens": 1_000_000})
        return run_model_costs(tmp_path), render_report(poll_run(tmp_path))

    costs, text = call("one", "lead_review", "mystery")
    assert costs["estimated_usd_cost"] is costs["by_job"][0]["estimated_usd_cost"] is None
    assert estimate_model_costs([], confirmed_findings=1)["estimated_usd_cost"] == 0
    assert "rate-card est no price" in text and "all attempts: no price = " in text
    assert "lead_review no price (1 calls)" in text
    funnel = compute_report_funnel({}, run_funnel={"costs": costs})
    assert funnel["costs"]["estimated_usd_cost"] is None
    assert "no price across 1 dispatched" in "\n".join(render_funnel_markdown_section(funnel))

    costs, text = call("two", "hunt_review", "claude-opus-5.6")
    assert (costs["estimated_usd_cost"], costs["cache_write_tokens"]) == (5.0, 2_000_000)
    assert costs["pricing_complete"] is False
    assert "all attempts: $5.00+ = " in text and "hunt_review $5.00 (1 calls)" in text


def test_run_costs_count_calls_logged_after_the_event_line_cap(tmp_path: Path) -> None:
    log = tmp_path / "data" / "logs" / "pipeline.jsonl"
    log.parent.mkdir(parents=True)
    call = {"event_type": "MODEL_CALL_COMPLETED", "run_id": "r", "job_id": "job_a", "attempt_id": "attempt_0001",
            "details": {"model_invocation_id": "late", "provider": "anthropic", "model": "claude-sonnet-5.5",
                        "terminal_status": "SUCCEEDED", "input_tokens": 10, "output_tokens": 5, "cache_tokens": 0}}
    log.write_text("{}\n" * funnel_module._MAX_LOG_LINES + json.dumps(call) + "\n", encoding="utf-8")
    assert run_model_costs(tmp_path)["dispatched_calls"] == 1
    assert compute_run_funnel(tmp_path)["costs"]["dispatched_calls"] == 1
    assert run_model_costs(tmp_path / "no-run") is None


def _lane_call(invocation: str, *, step: str = "-", job: str = "job_inference_security_review",
               input_tokens: int | None = 1_000_000, **details: Any) -> dict[str, Any]:
    return {"event_type": "MODEL_CALL_COMPLETED", "run_id": "r", "job_id": job, "attempt_id": "attempt_0001",
            "step_id": step,
            "details": {"model_invocation_id": invocation, "provider": "p", "model": "asked",
                        "terminal_status": "SUCCEEDED", "input_tokens": input_tokens, "output_tokens": 0,
                        "cache_tokens": 0, **details}}


def test_inference_lane_costs_split_the_job_cost_by_lane() -> None:
    prices = {"asked": {"input": 10, "output": 0}, "fallback": {"input": 3, "output": 0}}
    events = [
        _lane_call("triage", role="lead_triager"),
        _lane_call("planner", role="hunt_planner"),
        _lane_call("lead", step="lead_review", role="red_team_analyst"),
        _lane_call("lead-fallback", step="lead_review", role="red_team_analyst", served_model="fallback"),
        _lane_call("hunt", step="hunt_review", role="hypothesis_hunter"),
        _lane_call("hunt-replay", step="hunt_review", role="hypothesis_hunter", execution_mode="replay"),
        _lane_call("hunt-no-usage", step="hunt_review", input_tokens=None),
        _lane_call("chain", step="attack_chains", role="chain_composer"),
        _lane_call("club", step="club_verification", role="independent_verifier"),
        _lane_call("club-unpriced", step="club_verification", served_model="mystery"),
        _lane_call("comparison", step="publication"),
        _lane_call("elsewhere", step="lead_review", job="job_threat_model"),
    ]
    rows = inference_lane_costs(events, price_overrides=prices)
    assert {row["lane"]: (row["estimated_usd_cost"], row["dispatched_calls"]) for row in rows} == {
        "first_check": (10.0, 1), "lead_review": (13.0, 2), "hunt_review": (10.0, 2),
        "attack_chains": (10.0, 1), "club_verification": (10.0, 2), "other": (20.0, 2)}
    by_lane = {row["lane"]: row for row in rows}
    assert by_lane["hunt_review"]["reused_calls"] == by_lane["hunt_review"]["missing_usage_calls"] == 1
    assert by_lane["club_verification"]["unpriced_models"] == ["mystery"]
    job = next(row for row in estimate_model_costs(events, price_overrides=prices)["by_job"]
               if row["job_id"] == "job_inference_security_review")
    assert sum(row["estimated_usd_cost"] for row in rows) == job["estimated_usd_cost"]
    assert inference_lane_costs([events[-1]]) == []


def test_monitor_shows_lane_costs_growing_while_calls_finish(tmp_path: Path) -> None:
    log = PipelineLog(tmp_path)

    def finish(invocation: str, step: str, **usage: int) -> str:
        log.write("MODEL_CALL_COMPLETED", run_id=tmp_path.name, job_id="job_inference_security_review",
                  attempt_id="attempt_0001", step_id=step,
                  details={"model_invocation_id": invocation, "provider": "p", "model": "claude-opus-5.6",
                           "terminal_status": "SUCCEEDED", **usage})
        text = render_report(poll_run(tmp_path))
        return next(line for line in text.splitlines() if line.startswith("Inference review cost so far"))

    assert "Inference review cost" not in render_report(poll_run(tmp_path))
    usage = {"input_tokens": 1_000_000, "output_tokens": 0, "cache_tokens": 0}
    first = finish("one", "lead_review", **usage)
    assert ": $4.00 = " in first and "lead_review $4.00 (1 calls), hunt_review $0.00 (0 calls)" in first
    second = finish("two", "hunt_review", **usage)
    assert ": $8.00 = " in second and "hunt_review $4.00 (1 calls)" in second
    assert "lead_review $4.00+ (2 calls)" in finish("three", "lead_review")

    # A process killed while appending leaves half a line; the finished calls still count.
    whole = log.path.read_bytes()
    log.path.write_bytes(whole + whole.splitlines()[-1][:-20])
    assert ": $8.00+ = " in render_report(poll_run(tmp_path))


def test_monitor_shows_the_findings_while_packages_finish_and_then_the_linked_pairs(tmp_path: Path) -> None:
    log = PipelineLog(tmp_path)

    def shown() -> str:
        return next((line for line in render_report(poll_run(tmp_path)).splitlines()
                     if line.startswith("Supported or confirmed findings so far")), "")

    def write(event: str, step: str, attempt: str, details: dict[str, object]) -> str:
        log.write(event, run_id=tmp_path.name, job_id="job_inference_security_review", attempt_id=attempt,
                  step_id=step, details=details)
        return shown()

    def settle(lane: str, done: int, *found: tuple[str, str, str], attempt: str = "attempt_0001") -> str:
        rows = [{"claim_id": claim, "predicate": predicate, "state": state} for claim, predicate, state in found]
        return write("INFERENCE_REVIEW_PACKAGE_SETTLED", f"{lane}_review", attempt, {
            "lane": lane, "package_id": f"p{done}", "packages_done": done, "packages_total": 9,
            "findings": len(rows), "new_findings": rows})

    assert not shown()
    leak, overflow = ("leak", "info_disclosure", "supported"), ("overflow", "memory_corruption", "supported")
    # A leak and an overflow are no pair yet: whether anything links them is looked up when the chains are composed.
    assert settle("lead", 1, leak).endswith(
        ": 1 (0 confirmed); lead_review 1 (1 of 9 packages done); attack chains: links not looked up yet")
    assert ": 2 (0 confirmed); lead_review 1 (1 of 9 packages done), hunt_review 1 (1 of 9 packages done)" in settle(
        "hunt", 1, overflow)
    # The same finding from the other lane counts once, as confirmed when one of the lanes confirms it.
    line = settle("hunt", 2, (*leak[:2], "confirmed"), ("tool", "memory_corruption", "supported"))
    assert ": 3 (1 confirmed); " in line and "hunt_review 3 (2 of 9 packages done)" in line
    composed = "INFERENCE_REVIEW_ATTACK_CHAIN_COMPOSITION_COMPLETED"
    assert write(composed, "attack_chains", "attempt_0001", {"findings": 2, "pairs": 0, "chain_count": 0}).endswith(
        "; attack chains: 0 linked pairs of 2 findings")
    # A new attempt starts its lane and the chains from the beginning.
    line = settle("hunt", 1, attempt="attempt_0002")
    assert ": 1 (0 confirmed); lead_review 1 (1 of 9 packages done), hunt_review 0 (1 of 9" in line
    assert line.endswith("; attack chains: links not looked up yet")
    # An event from before the count of pairs says nothing about them.
    assert write(composed, "attack_chains", "attempt_0002", {"chain_count": 0}).endswith("links not looked up yet")
    assert write(composed, "attack_chains", "attempt_0002", {"findings": 5, "pairs": 7}).endswith(
        "; attack chains: 7 linked pairs of 5 findings")


def test_empty_or_partial_run_preserves_none_never_fabricates_zero(tmp_path: Path) -> None:
    empty_run = tmp_path / "run-empty"
    empty_run.mkdir()
    funnel = compute_run_funnel(empty_run)
    assert tuple(funnel["stages"].keys()) == FUNNEL_STAGE_ORDER
    for stage_name in FUNNEL_STAGE_ORDER:
        assert funnel["stages"][stage_name] is None
    assert funnel["sub_metrics"] == {
        "poc_sandbox_reproduced": None,
        "remediation_patch_stops_repro": None,
    }
    assert all(c["ratio"] is None for c in funnel["conversions"])
    assert funnel["timing"]["critical_path_jobs"] == []
    assert funnel["timing"]["critical_path_seconds"] is None

    md = "\n".join(render_funnel_markdown_section(funnel))
    assert "## Pipeline Effectiveness Funnel" in md
    assert "| 1 | `raw_sast_observations` | N/A |" in md
    assert "| 10 | `remediation_validated` | N/A |" in md


def test_complete_10_stage_funnel_scanner_matrix_and_fast_triage_truncations(tmp_path: Path) -> None:
    run_root = tmp_path / "2026-12-16-fast"
    run_root.mkdir()

    # Frozen fast-triage configuration
    resolved_cfg = {
        "jobs": {
            "job_independent_review_club": {"settings": {"enabled": False}},
            "job_inference_security_review": {
                "settings": {"roles": {"adjudication_judge": {"when": "conflict"}}}
            },
            "job_artifact_security_analysis": {"settings": {"enabled": False}},
        }
    }
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True)
    cfg_bytes = canonical_json(resolved_cfg)
    cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()
    (cfg_dir / "resolved.json").write_bytes(cfg_bytes)
    atomic_json(
        cfg_dir / "manifest.json",
        {
            "schema": "appsec-review/run-configuration/2",
            "resolved_sha256": cfg_sha,
            "selection": {"profile": "copilot-fast-triage"},
        },
    )

    # Emit tool invocations and model calls into pipeline.log
    plog = PipelineLog(run_root)
    plog.write(
        "TOOL_INVOCATION_COMPLETED",
        run_id=run_root.name,
        job_id="job_evidence_collection",
        attempt_id="attempt_0001",
        details={"tool_id": "tool-semgrep", "disposition": "SUCCEEDED", "result_count": 90, "gap_count": 0},
    )
    plog.write(
        "TOOL_INVOCATION_COMPLETED",
        run_id=run_root.name,
        job_id="job_evidence_collection",
        attempt_id="attempt_0001",
        details={
            "tool_id": "tool-cppcheck",
            "disposition": "FAILED",
            "result_count": 0,
            "gap_count": 1,
            "gaps": ["cppcheck timed out"],
        },
    )
    plog.write(
        "MODEL_CALL_COMPLETED",
        run_id=run_root.name,
        job_id="job_inference_security_review",
        attempt_id="attempt_0001",
        details={
            "model_invocation_id": "call-a",
            "provider": "copilot-sdk",
            "model": "gpt-6.3-astra",
            "terminal_status": "SUCCEEDED",
            "execution_mode": "inference",
            "input_tokens": 400_000,
            "output_tokens": 50_000,
            "cache_tokens": 0,
        },
    )

    # Scanner jobs: CodeQL ran, CI skipped (NOT_APPLICABLE), Dependency gapped
    _write_completed_instance(
        run_root,
        "job_codeql_analysis",
        started_offset=5,
        duration_seconds=25.0,
        counts={"observations": 30},
    )
    _write_completed_instance(
        run_root,
        "job_ci_configuration_analysis",
        started_offset=5,
        duration_seconds=1.0,
        terminal_status="NOT_APPLICABLE",
    )
    _write_completed_instance(
        run_root,
        "job_dependency_intelligence",
        started_offset=5,
        duration_seconds=6.0,
        terminal_status="COMPLETED_WITH_GAPS",
        gap_reasons=("OSV offline feed missing PyPI",),
        counts={"observations": 10},
    )

    # Review job artifacts
    sast_accounting = {
        "schema": "appsec-review/sast-alert-accounting/1",
        "eligible_total": 100,
        "excluded_out_of_scope_total": 30,
        "by_scanner": {
            "semgrep": {"eligible": 70, "admitted": 20, "by_disposition": {}},
            "codeql": {"eligible": 30, "admitted": 15, "by_disposition": {}},
        },
        "by_severity": {
            "high": {"eligible": 35, "admitted": 35, "by_disposition": {}},
            "medium": {"eligible": 40, "admitted": 0, "by_disposition": {}},
            "low": {"eligible": 25, "admitted": 0, "by_disposition": {}},
        },
        "by_disposition": {
            "claim": 10,
            "reviewed_no_claim": 25,
            "incomplete:severity_policy": 50,
            "incomplete:first_check_does_not_look_real": 8,
            "incomplete:first_check_undecided": 2,
            "incomplete:exploration_cutoff": 3,
            "incomplete:budget_deferred": 2,
        },
    }
    pkg_manifest = {
        "counts": {
            "non_lead_observations": {"inventory": 5},
            "packages": {"finding_lead": 18, "hunt": 12},
            "units": {"total": 20, "hunted": 12, "below_cutoff": 4},
        },
        "packages": [{"package_id": f"pkg-{i}"} for i in range(30)],
        "admission": [],
    }
    review_handoff = {
        "schema": "appsec-review/inference-review-handoff/3",
        "run_id": run_root.name,
        "accounting": {
            "claims_total": 14,
            "claims_by_state": {"confirmed": 4, "supported": 3, "contradicted": 5, "duplicate": 2},
            "lanes": [
                {"lane": "lead", "packages_expected": 18, "gapped_packages": 1},
                {"lane": "hunt", "packages_expected": 12, "gapped_packages": 0},
            ],
        },
        "partition": {
            "confirmed": ["f1", "f2", "f3", "f4"],
            "supported": ["f5", "f6", "f7"],
        },
    }
    _write_completed_instance(
        run_root,
        "job_inference_security_review",
        started_offset=30,
        duration_seconds=50.0,
        artifacts={
            "scores_and_findings/sast-alert-accounting.json": sast_accounting,
            "scores_and_findings/inference-review-handoff.json": review_handoff,
            "inference_review_packages/package-manifest.json": pkg_manifest,
        },
    )

    # PoC generation (3 compiled, 2 sandbox-reproduced)
    _write_completed_instance(
        run_root,
        "job_poc_generation",
        started_offset=80,
        duration_seconds=15.0,
        artifacts={
            "poc_reproducers/summary.json": {
                "schema": "appsec-review/poc-generation/1",
                "counts": {"candidates": 4, "omitted": 0, "by_status": {"compile_verified": 3, "compile_failed": 1}},
                "candidates": [
                    {"claim_id": "c1", "status": "compile_verified", "sandbox_execution": {"status": "reproduced", "crash_reproduced": True}},
                    {"claim_id": "c2", "status": "compile_verified", "sandbox_execution": {"status": "reproduced", "crash_reproduced": True}},
                    {"claim_id": "c3", "status": "compile_verified", "sandbox_execution": {"status": "not_reproduced", "crash_reproduced": False}},
                    {"claim_id": "c4", "status": "compile_failed", "sandbox_execution": None},
                ],
            }
        },
    )

    # Remediation planning (2 proposals generated, 2 capped)
    _write_completed_instance(
        run_root,
        "job_remediation_planning",
        started_offset=95,
        duration_seconds=10.0,
        artifacts={
            "remediation_plans/summary.json": {
                "schema": "appsec-review/remediation-planning/1",
                "items": [
                    {"status": "proposal_generated"},
                    {"status": "proposal_generated"},
                    {"status": "capped"},
                    {"status": "capped"},
                ],
            }
        },
    )

    # Remediation validation (2 validated, 1 patch_stops_repro)
    _write_completed_instance(
        run_root,
        "job_remediation_validation",
        started_offset=105,
        duration_seconds=12.0,
        artifacts={
            "remediation_validations/summary.json": {
                "schema": "appsec-review/remediation-validation-summary/1",
                "items": [
                    {"status": "build_checked"},
                    {"status": "static_checked"},
                ],
            },
            "remediation_validations/0/sandbox-repro-validation.json": {
                "status": "stopped_repro",
                "patch_stops_repro": True,
            },
            "remediation_validations/1/sandbox-repro-validation.json": {
                "status": "pre_patch_not_reproduced",
                "patch_stops_repro": False,
            },
        },
    )

    funnel = compute_run_funnel(run_root)
    assert funnel["stages"] == {
        "raw_sast_observations": 135,   # 100 eligible + 30 excluded + 5 non-lead
        "in_scope_leads": 100,
        "triaged_admitted": 35,
        "review_packages": 30,
        "analyzed_claims": 12,          # 14 total - 2 duplicates
        "verified_claims": 7,           # 4 confirmed + 3 supported
        "confirmed_findings": 4,
        "poc_compiled": 3,
        "remediation_generated": 2,
        "remediation_validated": 2,
    }
    assert funnel["sub_metrics"] == {
        "poc_sandbox_reproduced": 2,
        "remediation_patch_stops_repro": 1,
    }

    # Scanner matrix has ran, skipped, and gapped entries
    by_scanner = {(r["job_id"], r["scanner"]): r for r in funnel["scanner_matrix"]}
    assert by_scanner[("job_evidence_collection", "tool-semgrep")]["status"] == "ran"
    assert by_scanner[("job_evidence_collection", "tool-semgrep")]["raw_findings"] == 90
    assert by_scanner[("job_evidence_collection", "tool-cppcheck")]["status"] == "gapped"
    assert by_scanner[("job_ci_configuration_analysis", "ci_configuration_analysis")]["status"] == "skipped"
    assert by_scanner[("job_artifact_security_analysis", "artifact_security_analysis")]["status"] == "skipped"
    assert by_scanner[("job_dependency_intelligence", "dependency_intelligence")]["status"] == "gapped"
    assert by_scanner[("job_codeql_analysis", "codeql_analysis")]["status"] == "ran"

    # Truncation & exclusion summary
    trunc = funnel["truncation_and_exclusions"]
    assert trunc == {
        "profile": "copilot-fast-triage",
        "club_enabled": False,
        "judge_mode": "conflict",
        "skipped_medium_leads": 40,
        "skipped_low_leads": 25,
        "skipped_severity_policy_total": 63,
        "excluded_observations_total": 30,
        "truncated_packages_count": 6,   # 2 budget_deferred + 4 hunt units below_cutoff
        "capped_remediation_candidates": 2,
        "has_truncations_or_skips": True,
    }

    # Long-context prices above 272k input: 400k * $16/M + 50k * $60/M = $6.40 + $3.00 = $9.40; / 4 confirmed = $2.35
    assert funnel["costs"]["estimated_usd_cost"] == 9.4
    assert funnel["costs"]["cost_per_confirmed_finding"] == 2.35

    # Pure deterministic report funnel + Markdown section
    report_doc = {
        "run_id": run_root.name,
        "provenance": {"configuration_profile": {"name": "copilot-fast-triage"}},
        "summary": {
            "accounting": review_handoff["accounting"],
            "package_counts": {"total": 7, "publishable": 4, "verification_backlog": 3, "withheld": 0},
        },
        "findings": [{"finding_package_id": f"f{i}"} for i in range(4)],
        "verification_backlog": [{"finding_package_id": f"b{i}"} for i in range(3)],
        "withheld": [],
        "capabilities": {
            "poc_generation": {"available": True},
            "remediation_planning": {"available": True, "omitted_count": 2},
            "remediation_validation": {"available": False},
        },
        "poc_outcomes": {
            "status": "available",
            "items": [{"status": "compile_verified"}, {"status": "compile_verified"}, {"status": "compile_failed"}],
        },
        "remediation_planning": {
            "status": "available",
            "items": [{"status": "proposal_generated"}, {"status": "capped"}, {"status": "capped"}],
        },
        "remediation_validation": {"status": "none_available", "items": []},
    }
    rep_only = compute_report_funnel(report_doc)
    assert rep_only == compute_report_funnel(report_doc)
    assert rep_only["stages"]["raw_sast_observations"] is None
    assert rep_only["stages"]["confirmed_findings"] == 4
    assert rep_only["stages"]["poc_compiled"] == 2
    assert rep_only["stages"]["remediation_generated"] == 1
    assert rep_only["stages"]["remediation_validated"] is None

    merged = compute_report_funnel(report_doc, run_funnel=funnel)
    assert merged["stages"]["raw_sast_observations"] == 135
    assert merged["sub_metrics"]["poc_sandbox_reproduced"] == 2
    md_lines = render_funnel_markdown_section(merged)
    assert md_lines == render_funnel_markdown_section(merged)
    md_text = "\n".join(md_lines)
    assert "Truncation / Triage Scope Notice" in md_text
    assert "`copilot-fast-triage`" in md_text
    assert "`poc_sandbox_reproduced`: 2" in md_text
    assert "`rate_card_estimate_not_billing`" in md_text


def test_monitor_poll_run_and_render_report_include_effectiveness_funnel(tmp_path: Path) -> None:
    run_root = tmp_path / "monitor-funnel-run"
    run_root.mkdir()
    cfg = {"jobs": {"job_a": {"settings": {"enabled": True}}, "job_b": {"settings": {"enabled": True}}}}
    cfg_bytes = canonical_json(cfg)
    cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "resolved.json").write_bytes(cfg_bytes)
    atomic_json(
        cfg_dir / "manifest.json",
        {
            "schema": "appsec-review/run-configuration/2",
            "resolved_sha256": cfg_sha,
            "selection": {"profile": "copilot-fast-triage"},
        },
    )
    rel = {
        "schema": "appsec-review/implementation-release/1",
        "dependency_manifest": "a" * 64,
        "files": {},
        "jobs": {j: {"implementation": "b" * 64, "validation": "c" * 64} for j in ("job_a", "job_b")},
        "scripts_sha256": "d" * 64,
        "environment_requirements": [],
    }
    rel["sha256"] = digest(rel)
    rel_bytes = canonical_json(rel)
    (cfg_dir / "release.json").write_bytes(rel_bytes)
    atomic_json(
        run_root / "data" / "recovery" / "current.json",
        {
            "schema": "appsec-review/implementation-binding/1",
            "release_sha256": rel["sha256"],
            "release": {
                "path": "data/configuration/release.json",
                "sha256": hashlib.sha256(rel_bytes).hexdigest(),
            },
        },
    )

    plog = PipelineLog(run_root)
    plog.write("RUN_STARTED", run_id=run_root.name, orchestrator="dagster", details={"dagster_run_id": DAGSTER_UUID})
    gref = freeze_run_graph(
        run_root,
        {"job_a": [], "job_b": ["job_a"]},
        config_sha256=cfg_sha,
        dagster_run_id=DAGSTER_UUID,
        profile="copilot-fast-triage",
        source_sha256=rel["sha256"],
    )
    plog.write(
        "GRAPH_STARTED",
        run_id=run_root.name,
        orchestrator="dagster",
        details={"dagster_run_id": DAGSTER_UUID, "graph_reference": gref},
    )
    plog.write(
        "INCIDENTAL_LOG",
        run_id=run_root.name,
        job_id="job_a",
        attempt_id="attempt_0001",
        orchestrator="dagster",
        details={"dagster_run_id": DAGSTER_UUID, "opaque_payload": "SECRET_INTERNAL_PAYLOAD"},
    )
    _write_completed_instance(run_root, "job_a", started_offset=0, duration_seconds=7.5)

    snap = poll_run(run_root, dagster_run_id=DAGSTER_UUID)
    assert "effectiveness_funnel" in snap
    ef = snap["effectiveness_funnel"]
    assert ef["schema"] == SCHEMA
    assert ef["timing"]["critical_path_jobs"] == ["job_a"]
    assert ef["timing"]["critical_path_seconds"] == 7.5
    assert "SECRET_INTERNAL_PAYLOAD" not in json.dumps(snap)

    rendered = render_report(snap)
    assert "Funnel: raw_sast_observations=unknown" in rendered
    assert "rate_card_estimate_not_billing" in rendered
    assert "critical path 7.5s" in rendered
    assert "not findings or quality assurance" in rendered


def test_compute_critical_path_handles_cycles_without_hanging() -> None:
    path, total = compute_critical_path(
        {"job_x": 5.0, "job_y": 10.0},
        {"job_x": ["job_y"], "job_y": ["job_x"]},
    )
    assert total is not None and total >= 10.0
    assert len(path) >= 1
