"""Focused unit regressions for Chunk 1 (cells, ISR triage/hunt_plan/bounded_comparison, and Club wiring)."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import time
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.inference_review import BudgetSettings, ModelProfileSettings, RetrySettings
from appsec_review.inference import ModelOutputError, ModelResult, ReviewModelRequest
from appsec_review.inference.execution import CallContext
from appsec_review.inference.request import review_prompt
from appsec_review.inference.response_remediation import (
    REMEDIATION_EXHAUSTED_EVENT,
    REMEDIATION_STARTED_EVENT,
    REMEDIATION_SUCCEEDED_EVENT,
)
from appsec_review.jobs.job_inference_security_review.bounded_comparison import (
    SCHEMA as COMPARISON_SCHEMA,
    compare_question,
)
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet, schema_set
from appsec_review.jobs.job_inference_security_review.teams import _resolve_ctx_remediation_attempts
from appsec_review.review import red_discovery
from appsec_review.review.bounded_club import ClubQuestion
from appsec_review.review.budget import JobBudget
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import TURN_SCHEMA, CellSpec, cell_fingerprint, reuse_or_run, run_cell
from appsec_review.review.compact import Expansion
from appsec_review.review.hunt_plan import (
    BriefInputs,
    EntryFact,
    FileFact,
    FunctionFact,
    PlannerGuidance,
    RESULT_SCHEMA as HUNT_PLAN_SCHEMA,
    UnitFact,
    build_brief,
    run_planner,
)
from appsec_review.review.hunt_plan_settings import BriefBounds, HuntingSettings
from appsec_review.review.lead_families import Lead
from appsec_review.review.lead_triage import (
    RESULT_SCHEMA as TRIAGE_SCHEMA,
    TriageGuidance,
    run_triage,
)
from appsec_review.review.lead_triage_settings import TriageSettings
from appsec_review.review.models import CellStatus, GapClass, Lane, Role
from appsec_review.review.package_view import PackageView

REPO_ROOT = Path(__file__).resolve().parents[3]
ISR_SCHEMAS = schema_set(REPO_ROOT)

MANIFEST_SHA = "1" * 64
PKG_SHA = "2" * 64
GUIDANCE_SHA = "3" * 64
LEAD_ID = "asr:tool_observation:" + ("a" * 64)
SPAN_1 = "asr:source_span:" + ("b" * 64)
SPAN_2 = "asr:source_span:" + ("c" * 64)
UNSEEN_SPAN = "asr:source_span:" + ("f" * 64)


def _read_remediation_events(run_root: Path) -> list[dict[str, Any]]:
    log_path = run_root / "data" / "logs" / "pipeline.jsonl"
    if not log_path.is_file():
        return []
    events: list[dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("event_type") in {
            REMEDIATION_STARTED_EVENT,
            REMEDIATION_SUCCEEDED_EVENT,
            REMEDIATION_EXHAUSTED_EVENT,
        }:
            events.append(rec)
    return events


def _malformed_json_error(raw_bad: str = '{"schema":"appsec-review/worker-turn/1","action":') -> ModelOutputError:
    try:
        json.loads(raw_bad)
    except json.JSONDecodeError as decode_err:
        err = ModelOutputError(
            "model reply was not valid JSON",
            failure_class="no_json_object",
            rejected_output=raw_bad,
            raw_response=raw_bad,
        )
        err.__cause__ = decode_err
        return err
    raise AssertionError("expected JSONDecodeError")


def _assert_repair_contract(req: ReviewModelRequest, *, expected_attempt: int) -> dict[str, Any]:
    prompt = review_prompt(req, include_guidance=True)
    assert "repair" in prompt
    repair = prompt["repair"]
    assert repair["state"] == "response_remediation"
    assert repair["attempt"] == expected_attempt
    assert repair["previous_response"]
    assert repair["fault_cause"]
    assert repair["validation_errors"]
    contract = repair["expected_response_contract"]
    assert contract["enumerated_fields"]
    for field_spec in contract["enumerated_fields"].values():
        assert field_spec["allowed"]
        assert field_spec["meanings"]
    assert contract["relational_invariants"]
    return repair


class _CellCore:
    manifest_sha256 = MANIFEST_SHA

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def search(self, **parameters: Any) -> dict[str, Any]:
        self.calls.append(("search", dict(parameters)))
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": "search",
            "run_id": "2026-12-19-0001",
            "index_manifest": {"schema": "x", "sha256": MANIFEST_SHA, "content_sha256": "4" * 64},
            "indexes": [],
            "results": [
                {
                    "identity": SPAN_1,
                    "kind": "source_span",
                    "name": "parse_packet",
                    "payload": {},
                    "index": "source",
                    "shard_id": "default",
                    "location": {"path": "src/net.c", "start_line": 10, "end_line": 20},
                }
            ],
            "pagination": {"next_cursor": None},
            "coverage_gaps": [],
            "truncated": False,
            "duration_ms": 1,
        }

    def read_excerpt(self, **parameters: Any) -> dict[str, Any]:
        self.calls.append(("read_excerpt", dict(parameters)))
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": "read_excerpt",
            "run_id": "2026-12-19-0001",
            "index_manifest": {"schema": "x", "sha256": MANIFEST_SHA, "content_sha256": "4" * 64},
            "indexes": [],
            "results": [
                {
                    "identity": parameters["identity"],
                    "kind": "source_span",
                    "excerpt": "memcpy(buf, pkt, pkt_len);",
                    "payload": {"calls": SPAN_2},
                    "index": "source",
                    "shard_id": "default",
                }
            ],
            "pagination": {"next_cursor": None},
            "coverage_gaps": [],
            "truncated": False,
            "duration_ms": 1,
        }


def _make_cell_spec_and_cap(
    *,
    max_turns: int = 3,
    expand: Any = None,
    view: Any = None,
    provider: str = "copilot-sdk",
    model: str = "gemini-4-neon",
) -> tuple[CellSpec, CellCapability]:
    spec = CellSpec(
        manifest_sha256=MANIFEST_SHA,
        lane=Lane.HUNT,
        package_id="pkg-rem-1",
        package_sha256=PKG_SHA,
        claim_id="claim-" + ("9" * 64),
        role=Role.HYPOTHESIS_HUNTER,
        persona="native_memory_safety",
        stack_profile="c_cpp",
        strategy="sink_up",
        task="hunt/sink_up",
        task_input={"package": {"basis_sha256": MANIFEST_SHA}, "lead": LEAD_ID},
        round=0,
        round_delta_sha256=None,
        evidence_set=(LEAD_ID,),
        guidance_bundle_sha256=GUIDANCE_SHA,
        guidance_text="Bounded security review guidance.",
        provider=provider,
        model=model,
        reasoning="high",
        max_input_tokens=64_000,
        max_output_tokens=8_000,
        timeout_seconds=30,
        output_schema="appsec-review/red-discovery-result/1",
        validator_version="red-discovery-validator/1",
        view=view,
        expand=expand,
    )
    cap = CellCapability.issue(
        run_id="2026-12-19-0001",
        manifest_sha256=MANIFEST_SHA,
        package_id="pkg-rem-1",
        package_sha256=PKG_SHA,
        role=Role.HYPOTHESIS_HUNTER,
        round=0,
        tools=("search", "read_excerpt"),
        indexes=("source",),
        entities=(LEAD_ID, SPAN_1, SPAN_2, UNSEEN_SPAN),
        entity_prefixes=(),
        max_queries=4,
        max_turns=max_turns,
        page_size=10,
        max_depth=2,
        max_result_bytes=16_384,
    )
    return spec, cap


def _red_result(*, evidence_refs: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "schema": "appsec-review/red-discovery-result/1",
        "package": {"basis_sha256": MANIFEST_SHA},
        "role": "hypothesis_hunter",
        "round_id": "0",
        "result_status": "completed",
        "lead_accounting": [],
        "proposals": [],
        "proof_obligations": [],
        "taint_paths": [],
        "chain_seeds": [],
        "evidence_refs": evidence_refs if evidence_refs is not None else [],
        "evidence_requests": [],
        "gaps": [],
    }


def _ev_ref(local_id: str, entity_id: str) -> dict[str, Any]:
    return {
        "local_id": local_id,
        "entity_id": entity_id,
        "shard_id": None,
        "shard_sha256": None,
        "relation": "nominates",
        "predicate": "affected_construct",
        "locator": {"kind": "unresolved", "reason": "retrieved span"},
    }


def _red_validator(doc: Any) -> list[str]:
    errs = list(ISR_SCHEMAS.errors("red-discovery-result", doc))
    inv = red_discovery.RedInvocation(
        role=Role.HYPOTHESIS_HUNTER,
        round=0,
        basis_sha256=MANIFEST_SHA,
        lead_ids=(),
    )
    errs.extend(
        red_discovery.admission_errors(
            doc, inv, red_discovery.RedOutputLimits(max_evidence_refs=192, max_result_bytes=200_000)
        )
    )
    return errs


def test_run_cell_turn1_and_turn2_recover_on_attempt3_from_json_enum_and_213_evidence_refs(
    tmp_path: Path,
) -> None:
    """Turn 1 and Turn 2+ each recover on remediation attempt 3 (4th call) while preserving retrieved state."""
    run_root = tmp_path / "run-cell-rem"
    ctx = CallContext(run_root, "2026-12-19-0001", "job_inference_security_review", "attempt_0001", "hunt_review", "teams")
    view = PackageView(
        document={},
        labels={"L1": LEAD_ID},
        files={},
        locator_paths=frozenset({"src/net.c"}),
        lead_refs=(LEAD_ID,),
        packaged_refs=frozenset({LEAD_ID}),
    )

    def _expand_compact_or_direct(compact: Any, labels: Any) -> Expansion:
        if isinstance(compact, dict) and "cites_label" in compact:
            label = compact["cites_label"]
            resolved = labels.resolve(label)
            if resolved is None:
                return Expansion(errors=[f"citation label {label} is unseen in this cell's package or transcript"])
            return Expansion(result=_red_result(evidence_refs=[_ev_ref("e1", resolved)]))
        return Expansion(result=dict(compact))

    spec, cap = _make_cell_spec_and_cap(max_turns=3, expand=_expand_compact_or_direct, view=view)
    base_fp = cell_fingerprint(spec, cap)
    core = _CellCore()
    seen_requests: list[ReviewModelRequest] = []
    turn1_calls = 0
    turn2_calls = 0

    over_192_refs = [_ev_ref(f"e{i}", LEAD_ID) for i in range(1, 214)]
    assert len(over_192_refs) == 213

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        nonlocal turn1_calls, turn2_calls
        seen_requests.append(req)
        # Pure schema/output remediation must NOT cross-model failover gemini-4-neon -> gemini-4-hydrogen.
        assert (req.provider, req.model, req.reasoning) == ("copilot-sdk", "gemini-4-neon", "high")
        if not req.transcript:
            turn1_calls += 1
            if turn1_calls == 1:
                raise _malformed_json_error('{"action":"retrieve","requests":[unquoted}')
            if turn1_calls == 2:
                repair_1 = _assert_repair_contract(req, expected_attempt=1)
                assert repair_1["fault_cause"] == "json_parse_error"
                assert "unquoted" in repair_1["previous_response"]
                return ModelResult({"schema": TURN_SCHEMA, "action": "bogus"}, input_tokens=120, output_tokens=15)
            if turn1_calls == 3:
                repair_2 = _assert_repair_contract(req, expected_attempt=2)
                assert '"action": "bogus"' in repair_2["previous_response"]
                return ModelResult({"schema": TURN_SCHEMA, "action": "retrieve", "requests": []}, input_tokens=120, output_tokens=15)
            repair_3 = _assert_repair_contract(req, expected_attempt=3)
            assert any("requests must be a list" in e for e in repair_3["validation_errors"])
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [{"tool": "search", "parameters": {"query": "parse_packet"}}],
                },
                input_tokens=130,
                output_tokens=20,
            )

        # Turn 2: transcript from Turn 1 must remain intact across all 3 remediation attempts!
        turn2_calls += 1
        assert len(req.transcript) == 2
        app_turn = req.transcript[1]
        assert app_turn["responses"][0]["results"][0]["identity"] == SPAN_1
        assert app_turn["responses"][0]["results"][0]["label"] == "Q1"

        if turn2_calls == 1:
            # Exact archived 2026-12-18-0002 failure: 213 evidence_refs > 192 limit!
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "final", "result": _red_result(evidence_refs=over_192_refs)},
                input_tokens=250,
                output_tokens=300,
            )
        if turn2_calls == 2:
            repair_t2_1 = _assert_repair_contract(req, expected_attempt=1)
            assert any("evidence_refs holds 213 items; the limit is 192" in e for e in repair_t2_1["validation_errors"])
            # Unseen label L99 rejected by compact expansion
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "final", "result": {"cites_label": "L99"}},
                input_tokens=260,
                output_tokens=40,
            )
        if turn2_calls == 3:
            repair_t2_2 = _assert_repair_contract(req, expected_attempt=2)
            assert repair_t2_2["fault_cause"] == "relational_or_citation_violation"
            assert any("L99" in e for e in repair_t2_2["validation_errors"])
            # Unseen direct identity UNSEEN_SPAN rejected by _citation_errors
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": _red_result(evidence_refs=[_ev_ref("e1", UNSEEN_SPAN)]),
                },
                input_tokens=260,
                output_tokens=45,
            )
        repair_t2_3 = _assert_repair_contract(req, expected_attempt=3)
        assert repair_t2_3["fault_cause"] == "relational_or_citation_violation"
        assert any(UNSEEN_SPAN in e for e in repair_t2_3["validation_errors"])
        # Valid final citing Q1 retrieved in Turn 1!
        return ModelResult(
            {"schema": TURN_SCHEMA, "action": "final", "result": {"cites_label": "Q1"}},
            input_tokens=270,
            output_tokens=50,
        )

    outcome = reuse_or_run(
        spec,
        infer=_infer,
        core=core,
        capability=cap,
        receipts_root=run_root / "cells",
        validate_final=_red_validator,
        max_attempts=3,
        retry_on_invalid_output=True,
        execution_context=ctx,
    )

    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.record.cell_id == base_fp
    assert outcome.record.attempts == 1
    assert (turn1_calls, turn2_calls) == (4, 4)
    assert len(seen_requests) == 8
    # Turn 1 retrieval executed once and was never re-run during Turn 2 remediation!
    assert len(core.calls) == 1 and core.calls[0][0] == "search"
    assert outcome.result is not None
    assert outcome.result["evidence_refs"] == [_ev_ref("e1", SPAN_1)]

    events = _read_remediation_events(run_root)
    event_types = [e["event_type"] for e in events]
    assert event_types == [
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_SUCCEEDED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_SUCCEEDED_EVENT,
    ]
    assert events[3]["details"]["remediation_attempt"] == 3
    assert events[7]["details"]["remediation_attempt"] == 3


@pytest.mark.parametrize(
    ("rem_attempts", "expected_calls"),
    [
        (None, 4),  # default 3 remediation attempts -> 1 + 3 = 4 total calls
        (1, 2),     # custom 1 remediation attempt -> 1 + 1 = 2 total calls
        (5, 6),     # custom 5 remediation attempts -> 1 + 5 = 6 total calls
    ],
)
def test_run_cell_remediation_exhaustion_and_custom_attempt_counts_without_outer_restart(
    tmp_path: Path,
    rem_attempts: int | None,
    expected_calls: int,
) -> None:
    run_root = tmp_path / f"exhaust-{rem_attempts}"
    ctx = CallContext(run_root, "2026-12-19-0001", "job_inference_security_review", "attempt_0001")
    spec, cap = _make_cell_spec_and_cap(max_turns=2)
    calls: list[ReviewModelRequest] = []

    def _always_invalid(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        calls.append(req)
        return ModelResult({"schema": TURN_SCHEMA, "action": "bogus_enum"}, input_tokens=50, output_tokens=10)

    outcome = run_cell(
        spec,
        infer=_always_invalid,
        core=_CellCore(),
        capability=cap,
        receipts_root=run_root / "cells",
        validate_final=_red_validator,
        max_attempts=3,
        retry_on_invalid_output=True,
        response_remediation_attempts=rem_attempts,
        execution_context=ctx,
    )

    assert outcome.record.status is CellStatus.INVALID
    assert outcome.record.attempts == 1  # No redundant outer full-cell restarts after in-place exhaustion!
    assert [g.gap_class for g in outcome.gaps] == [GapClass.SCHEMA_ERROR]
    assert len(calls) == expected_calls

    events = _read_remediation_events(run_root)
    expected_rem = 3 if rem_attempts is None else rem_attempts
    assert [e["event_type"] for e in events] == (
        [REMEDIATION_STARTED_EVENT] * expected_rem + [REMEDIATION_EXHAUSTED_EVENT]
    )
    assert events[-1]["details"]["remediation_attempts_tried"] == expected_rem


def test_lead_triage_three_attempt_remediation_recovery_and_exhaustion(tmp_path: Path) -> None:
    target = Lead(
        "obs-rem-1",
        "source_sast",
        "tool-custom",
        "custom-rule",
        None,
        "unknown",
        "unknown",
        "potential buffer issue",
        (),
        "src/net.c",
        12,
        True,
        "observations",
        "default",
        "5" * 64,
    )
    triage_settings = TriageSettings(True, 20, "triage", 200, 24, 200, ())
    profile = ModelProfileSettings("copilot-sdk", "gemini-4-neon", "low", 32_000, 1_400, 0, 2, 30)
    guidance = TriageGuidance({"sha256": "a" * 64}, "bounded triage guidance")
    triage_schemas = SchemaSet(REPO_ROOT / "docs" / "schemas" / "inference-security-review")

    # 1. Recovery on remediation attempt 3 (4th call)
    rec_root = tmp_path / "triage-recover"
    seen_rec: list[ReviewModelRequest] = []

    def _recover_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_rec.append(req)
        n = len(seen_rec)
        if n == 1:
            raise _malformed_json_error('{"schema":"appsec-review/lead-triage-result/1","items":[')
        if n == 2:
            _assert_repair_contract(req, expected_attempt=1)
            return ModelResult({"schema": TRIAGE_SCHEMA, "items": []}, input_tokens=40, output_tokens=15)
        if n == 3:
            repair = _assert_repair_contract(req, expected_attempt=2)
            assert any("obs-rem-1" in e for e in repair["validation_errors"])
            return ModelResult(
                {
                    "schema": TRIAGE_SCHEMA,
                    "items": [
                        {
                            "lead_id": "obs-rem-1",
                            "severity": "critical_plus",  # invalid enum
                            "basis": "code_context",
                            "reason": "Bad severity enum.",
                        }
                    ],
                },
                input_tokens=40,
                output_tokens=15,
            )
        _assert_repair_contract(req, expected_attempt=3)
        return ModelResult(
            {
                "schema": TRIAGE_SCHEMA,
                "items": [
                    {
                        "lead_id": "obs-rem-1",
                        "severity": "high",
                        "basis": "code_context",
                        "reason": "Unbounded packet copy into fixed stack buffer.",
                    }
                ],
            },
            input_tokens=45,
            output_tokens=20,
        )

    outcome = run_triage(
        [target],
        settings=triage_settings,
        profile=profile,
        infer=_recover_infer,
        read_excerpt=lambda _lead: (["void f(void) { memcpy(dst, src, n); }"], None),
        reference=None,
        guidance=guidance,
        schemas=triage_schemas,
        max_attempts=2,
        response_remediation_attempts=3,
    )
    assert outcome.model_calls == 4 and len(seen_rec) == 4
    assert outcome.assessments["obs-rem-1"].assessed is not None
    assert outcome.assessments["obs-rem-1"].assessed.value == "high"
    attempt_hashes = [a["request_sha256"] for a in outcome.document["batches"][0]["attempts"]]
    assert len(set(attempt_hashes)) == 4

    # 2. Exhaustion after 3 remediation attempts (4 total calls)
    ex_calls: list[ReviewModelRequest] = []
    ex_out = run_triage(
        [target],
        settings=triage_settings,
        profile=profile,
        infer=lambda req, **_kw: ex_calls.append(req) or ModelResult({"schema": TRIAGE_SCHEMA, "items": []}),
        read_excerpt=lambda _lead: (["void f(void) {}"], None),
        reference=None,
        guidance=guidance,
        schemas=triage_schemas,
        max_attempts=2,
        response_remediation_attempts=3,
    )
    assert ex_out.model_calls == 4 and len(ex_calls) == 4
    assert ex_out.document["batches"][0]["gap"] == "triage_failed:invalid_output"
    assert len(set(a["request_sha256"] for a in ex_out.document["batches"][0]["attempts"])) == 4


def test_hunt_plan_three_attempt_remediation_recovery_and_exhaustion(tmp_path: Path) -> None:
    brief = build_brief(
        BriefInputs(
            "2026-12-19-0001",
            MANIFEST_SHA,
            (("comp:net", "src"),),
            {"C": 1},
            (("bu:net", ("C",)),),
            (FileFact("src/net.c", "asr:source_file:" + ("1" * 64), "C", "comp:net", 800, None, 1, 0, 0),),
            (FunctionFact("asr:symbol:" + ("2" * 64), "parse_packet", "src/net.c", 10, sinks=1, entries=1),),
            (EntryFact("asr:entry_point:" + ("3" * 64), "src/net.c", 10, "network", "parse_packet", "asr:symbol:" + ("2" * 64)),),
            (UnitFact("u1", 1, 800, ("src/net.c",), None, 1, True),),
        ),
        BriefBounds(),
        agents=2,
        max_areas=3,
        hunt_max_units=2,
    )
    hunt_settings = HuntingSettings(enabled=True, agents=2, max_areas=3)
    profile = ModelProfileSettings("copilot-sdk", "gemini-4-neon", "high", 64_000, 8_000, 0, 2, 30)
    guidance = PlannerGuidance({"sha256": "b" * 64}, "bounded planner guidance")
    planner_schemas = SchemaSet(REPO_ROOT / "docs" / "schemas" / "inference-security-review")

    rec_root = tmp_path / "planner-recover"
    seen: list[ReviewModelRequest] = []

    def _planner_infer(req: ReviewModelRequest, **_kw: Any) -> ModelResult:
        seen.append(req)
        n = len(seen)
        if n == 1:
            raise _malformed_json_error('{"schema":"appsec-review/hunting-campaign-plan/1",')
        if n == 2:
            _assert_repair_contract(req, expected_attempt=1)
            # N99 is not in brief; because n=2 is NOT the final remediation attempt, salvage=False rejects it!
            return ModelResult(
                {
                    "schema": HUNT_PLAN_SCHEMA,
                    "areas": [
                        {
                            "area_id": "net",
                            "title": "Network parser",
                            "mission": "Inspect parse_packet.",
                            "weakness_classes": ["memory_corruption"],
                            "priority": 1,
                            "agents": 2,
                            "files": ["F1"],
                            "functions": ["N1", "N99"],
                            "entry_points": ["E1"],
                            "rationale": "Ingress surface.",
                        }
                    ],
                    "unassigned": [],
                    "gaps": [],
                },
                input_tokens=60,
                output_tokens=30,
            )
        if n == 3:
            repair = _assert_repair_contract(req, expected_attempt=2)
            assert any("N99" in e for e in repair["validation_errors"])
            return ModelResult({"schema": HUNT_PLAN_SCHEMA, "areas": "not-a-list"}, input_tokens=60, output_tokens=20)
        _assert_repair_contract(req, expected_attempt=3)
        return ModelResult(
            {
                "schema": HUNT_PLAN_SCHEMA,
                "areas": [
                    {
                        "area_id": "net",
                        "title": "Network parser",
                        "mission": "Inspect parse_packet.",
                        "weakness_classes": ["memory_corruption"],
                        "priority": 1,
                        "agents": 2,
                        "files": ["F1"],
                        "functions": ["N1"],
                        "entry_points": ["E1"],
                        "rationale": "Ingress surface.",
                    }
                ],
                "unassigned": [],
                "gaps": [],
            },
            input_tokens=65,
            output_tokens=35,
        )

    out = run_planner(
        brief,
        settings=hunt_settings,
        profile=profile,
        infer=_planner_infer,
        guidance=guidance,
        schemas=planner_schemas,
        max_attempts=2,
        response_remediation_attempts=3,
        run_root=rec_root,
    )
    assert out.planned is True and out.model_calls == 4 and len(seen) == 4
    assert len(set(a["request_sha256"] for a in out.document["attempts"])) == 4
    rec_events = [e["event_type"] for e in _read_remediation_events(rec_root)]
    assert rec_events == [REMEDIATION_STARTED_EVENT] * 3 + [REMEDIATION_SUCCEEDED_EVENT]

    # Exhaustion after 3 remediation attempts (4 total calls)
    ex_root = tmp_path / "planner-exhaust"
    ex_out = run_planner(
        brief,
        settings=hunt_settings,
        profile=profile,
        infer=lambda _req, **_kw: ModelResult({"schema": HUNT_PLAN_SCHEMA, "areas": "bad"}),
        guidance=guidance,
        schemas=planner_schemas,
        max_attempts=2,
        response_remediation_attempts=3,
        run_root=ex_root,
    )
    assert ex_out.planned is False and ex_out.model_calls == 4
    assert ex_out.document["gap"] == "hunt_plan_unavailable:invalid_output"
    ex_events = [e["event_type"] for e in _read_remediation_events(ex_root)]
    assert ex_events == [REMEDIATION_STARTED_EVENT] * 3 + [REMEDIATION_EXHAUSTED_EVENT]


def test_bounded_comparison_three_attempt_remediation_recovery_and_exhaustion(tmp_path: Path) -> None:
    sym_a = "asr:symbol:" + ("a" * 64)
    sym_b = "asr:symbol:" + ("b" * 64)
    question = ClubQuestion(
        "q-rem",
        "receipt",
        "Is a UTC stamp stored?",
        "build B",
        "PART_1",
        "Which formatter receives the write?",
        "Local formatting is the default.",
        "release owner",
        (sym_a, sym_b),
        True,
    )
    work = SimpleNamespace(package_id="package-1", sha256="9" * 64, lane=Lane.HUNT)
    evidence = {
        sym_a: {"path": "writer.py", "lines": [2, 2], "file_sha256": "1" * 64, "text": ["2| writer = UTC"]},
        sym_b: {"path": "defaults.py", "lines": "4-4", "file_sha256": "2" * 64, "text": "default = Local"},
    }
    valid_answer = {
        "schema": COMPARISON_SCHEMA,
        "question_id": "q-rem",
        "binding": "build B",
        "disposition": "property_supported",
        "assessment": "The bound writer persists its UTC stamp.",
        "citations": [{"evidence_id": sym_a, "span": 0, "line": 2, "quote": "writer = UTC"}],
        "counterassessment": "Local is the default, not the selected writer.",
        "countercitations": [{"evidence_id": sym_b, "span": 0, "line": 4, "quote": "default = Local"}],
        "missing": None,
    }
    profile = ModelProfileSettings("copilot-sdk", "gemini-4-neon", "low", 8192, 512, 0, 1, 30)

    # 1. Recovery on attempt 3 (4th call)
    rec_run = tmp_path / "comp-recover"
    seen_comp: list[ReviewModelRequest] = []

    def _comp_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_comp.append(req)
        n = len(seen_comp)
        if n == 1:
            raise _malformed_json_error('{"schema":"appsec-review/bounded-comparison-answer/1",')
        if n == 2:
            _assert_repair_contract(req, expected_attempt=1)
            return ModelResult({**valid_answer, "disposition": "wrong_enum"}, input_tokens=80, output_tokens=30)
        if n == 3:
            _assert_repair_contract(req, expected_attempt=2)
            bad_quote = {
                **valid_answer,
                "citations": [{"evidence_id": sym_a, "span": 0, "line": 2, "quote": "wrong quote"}],
            }
            return ModelResult(bad_quote, input_tokens=80, output_tokens=30)
        repair_3 = _assert_repair_contract(req, expected_attempt=3)
        assert any("did not quote the disclosed source line" in e for e in repair_3["validation_errors"])
        return ModelResult(valid_answer, input_tokens=85, output_tokens=35)

    rec_budget = JobBudget(
        rec_run / "budget",
        BudgetSettings(2, 10, 100_000, 10_000, 4, 120),
        clock=time.monotonic,
        timing_mode="active_v2",
    )
    assert rec_budget.reserve(Lane.HUNT)
    rec_ctx = SimpleNamespace(
        run_id=rec_run.name,
        run_root=rec_run,
        attempt_id="attempt_0001",
        repository_root=REPO_ROOT,
        schemas=ISR_SCHEMAS,
        core=SimpleNamespace(manifest_sha256="f" * 64),
        profile=lambda _r: profile,
        infer=_comp_infer,
        allow_new_calls=True,
        budget=rec_budget,
    )
    out = compare_question(rec_ctx, work, question, evidence, response_remediation_attempts=3)
    assert out["execution"] == "valid_final"
    assert out["answer"] == valid_answer
    assert len(seen_comp) == 4
    assert rec_budget.snapshot().model_turns == 4
    assert rec_budget.snapshot().active_owners == ()
    assert [e["event_type"] for e in _read_remediation_events(rec_run)] == (
        [REMEDIATION_STARTED_EVENT] * 3 + [REMEDIATION_SUCCEEDED_EVENT]
    )

    # 2. Exhaustion after 3 remediation attempts (4 total calls) ends the question as a named gap and settles budget
    ex_run = tmp_path / "comp-exhaust"
    ex_calls: list[ReviewModelRequest] = []
    ex_budget = JobBudget(
        ex_run / "budget",
        BudgetSettings(2, 10, 100_000, 10_000, 4, 120),
        clock=time.monotonic,
        timing_mode="active_v2",
    )
    assert ex_budget.reserve(Lane.HUNT)
    ex_ctx = replace_ns = SimpleNamespace(
        run_id=ex_run.name,
        run_root=ex_run,
        attempt_id="attempt_0001",
        repository_root=REPO_ROOT,
        schemas=ISR_SCHEMAS,
        core=SimpleNamespace(manifest_sha256="f" * 64),
        profile=lambda _r: profile,
        infer=lambda req, **_kw: ex_calls.append(req) or ModelResult({"action": "retrieve", "requests": []}, 50, 20),
        allow_new_calls=True,
        budget=ex_budget,
    )
    assert ex_ctx is replace_ns
    out = compare_question(ex_ctx, work, question, evidence, response_remediation_attempts=3)
    assert (out["execution"], out["reason"], out["answer"]) == ("exhausted", "invalid_answer", None)
    assert len(ex_calls) == 4
    assert ex_budget.snapshot().model_turns == 4
    assert ex_budget.snapshot().active_owners == ()
    assert [e["event_type"] for e in _read_remediation_events(ex_run)] == (
        [REMEDIATION_STARTED_EVENT] * 3 + [REMEDIATION_EXHAUSTED_EVENT]
    )


def test_ctx_remediation_wiring_respects_retry_overrides_and_resolved_config(tmp_path: Path) -> None:
    run_root = tmp_path / "cfg-run"
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "resolved.json").write_text(
        json.dumps({"turn_limits": {"response_remediation_attempts": 4}}),
        encoding="utf-8",
    )

    enabled_retry = RetrySettings(
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        retry_on_invalid_output=True,
        backoff_seconds=(),
    )
    disabled_invalid = replace(enabled_retry, retry_on_invalid_output=False)
    single_attempt = replace(enabled_retry, max_attempts=1)

    ctx_default = SimpleNamespace(run_root=run_root, settings=SimpleNamespace(retry=enabled_retry))
    assert _resolve_ctx_remediation_attempts(ctx_default) == 4

    ctx_no_invalid = SimpleNamespace(run_root=run_root, settings=SimpleNamespace(retry=disabled_invalid))
    assert _resolve_ctx_remediation_attempts(ctx_no_invalid) == 0

    ctx_one_attempt = SimpleNamespace(run_root=run_root, settings=SimpleNamespace(retry=single_attempt))
    assert _resolve_ctx_remediation_attempts(ctx_one_attempt) == 0

    ctx_explicit = SimpleNamespace(
        run_root=run_root,
        settings=SimpleNamespace(retry=disabled_invalid),
        response_remediation_attempts=5,
    )
    assert _resolve_ctx_remediation_attempts(ctx_explicit) == 5


def test_chains_and_teams_run_cell_wires_three_attempt_remediation(tmp_path: Path) -> None:
    from contextlib import nullcontext
    from appsec_review.jobs.job_inference_security_review import chains, teams

    run_root = tmp_path / "chains-rem"
    spec, cap = _make_cell_spec_and_cap(
        max_turns=1,
        provider="copilot-sdk",
        model="gemini-4-neon",
    )
    chain_spec = replace(
        spec,
        role=Role.ATTACK_CHAIN_ANALYST,
        task="chain_composer",
        output_schema="appsec-review/chain-composer-result/1",
    )
    chain_cap = CellCapability.issue(
        run_id="2026-12-19-0001",
        manifest_sha256=MANIFEST_SHA,
        package_id="pkg-rem-1",
        package_sha256=PKG_SHA,
        role=Role.ATTACK_CHAIN_ANALYST,
        round=0,
        tools=(),
        indexes=("source",),
        entities=(LEAD_ID,),
        entity_prefixes=(),
        max_queries=0,
        max_turns=1,
        page_size=10,
        max_depth=2,
        max_result_bytes=16_384,
    )
    cell = teams._Cell(chain_spec, chain_cap, "composer")
    profile = ModelProfileSettings("copilot-sdk", "gemini-4-neon", "high", 64_000, 8_000, 0, 1, 30)
    retry = RetrySettings(
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        retry_on_invalid_output=True,
        backoff_seconds=(),
    )
    budget = JobBudget(
        run_root / "budget",
        BudgetSettings(2, 10, 500_000, 100_000, 4, 120),
        clock=time.monotonic,
        timing_mode="active_v2",
    )
    assert budget.reserve(Lane.HUNT)
    seen: list[ReviewModelRequest] = []

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen.append(req)
        if len(seen) < 4:
            return ModelResult({"schema": TURN_SCHEMA, "action": "final", "result": {"wrong_key": 1}}, 50, 20)
        _assert_repair_contract(req, expected_attempt=3)
        return ModelResult(
            {"schema": TURN_SCHEMA, "action": "final", "result": {"candidates": [], "gaps": []}},
            60,
            25,
        )

    ctx = SimpleNamespace(
        run_root=run_root,
        run_id="2026-12-19-0001",
        attempt_id="attempt_0001",
        core=_CellCore(),
        infer=_infer,
        receipts_root=run_root / "cells",
        budget=budget,
        semaphore=SimpleNamespace(acquire=lambda _lane: nullcontext()),
        allow_new_calls=True,
        result_cache=None,
        profile=lambda _r: profile,
        settings=SimpleNamespace(
            retry=retry,
            budgets=BudgetSettings(2, 10, 500_000, 100_000, 4, 120),
            profile_for=lambda _r: profile,
        ),
    )

    chains._run_cell(ctx, cell, lambda res: ISR_SCHEMAS.errors("chain-composer-result", res))
    assert cell.record is not None and cell.record.status is CellStatus.SUCCEEDED
    assert len(seen) == 4
    assert cell.outcome is not None and cell.outcome.result == {"candidates": [], "gaps": []}
