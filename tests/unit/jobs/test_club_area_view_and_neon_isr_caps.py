"""Unit regressions for _ClubAreaView.files expand handling, empirical JSON transcript budgets,
bare verifier-compact parsing, and consolidated red_output limits in copilot-prod-neon."""
from __future__ import annotations

from dataclasses import replace

import json
from pathlib import Path
from typing import Any

from appsec_review.config import load_config
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.inference.claude_cli import parse_model_payload
from appsec_review.jobs.job_independent_review_club.manager import _ClubAreaView
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import TURN_SCHEMA, CellSpec, _next_turn_transcript_budgets, run_cell
from appsec_review.review.models import CellStatus, Lane, Role

REPO_ROOT = Path(__file__).resolve().parents[3]
MANIFEST = "a" * 64
SYM_ID = "asr:symbol:" + "b" * 64


class _StubCore:
    manifest_sha256 = MANIFEST

    def find(self, **parameters: Any) -> dict[str, Any]:
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": "find",
            "run_id": "2026-12-16-0002",
            "index_manifest": {"schema": "x", "sha256": MANIFEST, "content_sha256": "c" * 64},
            "indexes": [],
            "results": [
                {
                    "identity": parameters.get("identity", SYM_ID),
                    "kind": "symbol",
                    "name": "verify_ticket",
                    "index": "analysis",
                    "shard_id": "default",
                    "location": {"path": "src/auth.cpp", "start_line": 10, "end_line": 25},
                    "payload": {},
                }
            ],
            "pagination": {"next_cursor": None},
            "coverage_gaps": [],
            "truncated": False,
            "duration_ms": 1,
        }


def test_club_area_view_handles_expand_files_label_and_missing_file_without_attribute_error(
    tmp_path: Path,
) -> None:
    view = _ClubAreaView(
        labels={"A1": SYM_ID},
        locator_paths=frozenset({"src/auth.cpp"}),
        packaged_refs=frozenset({SYM_ID}),
    )
    assert view.files == {}
    assert view.lead_refs == ()
    assert view.texts == {}
    assert len(view.view_sha256) == 64
    ext_view, added = view.with_extra(["asr:symbol:" + "d" * 64])
    assert "A2" in ext_view.labels and len(added) == 1

    cap = CellCapability(
        run_id="2026-12-16-0002",
        manifest_sha256=MANIFEST,
        package_id="club:prop:1",
        package_sha256="e" * 64,
        role=Role.INDEPENDENT_VERIFIER,
        round=0,
        tools=("expand", "find"),
        entity_prefixes=(),
        graph_scopes=(),
        page_size=25,
        max_depth=4,
        indexes=("analysis", "source"),
        entities=(SYM_ID,),
        max_queries=4,
        max_turns=3,
    )
    cap = replace(cap, capability_sha256=cap.compute_sha256())
    spec = CellSpec(
        manifest_sha256=MANIFEST,
        lane=Lane.HUNT,
        package_id="club:prop:1",
        package_sha256="e" * 64,
        claim_id="claim-1",
        role=Role.INDEPENDENT_VERIFIER,
        persona="generalist",
        stack_profile="cpp",
        strategy="verify",
        task="verify_claim",
        task_input={"claim": "claim-1"},
        round=0,
        round_delta_sha256=None,
        evidence_set=(SYM_ID,),
        guidance_bundle_sha256="f" * 64,
        guidance_text="verify",
        provider="copilot-sdk",
        model="claude-sonnet-5.5",
        reasoning="high",
        max_input_tokens=400_000,
        max_output_tokens=32_768,
        timeout_seconds=60,
        output_schema="appsec-review/verifier-result/1",
        validator_version="1",
        view=view,
    )

    turn_idx = [0]

    def fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        turn_idx[0] += 1
        if turn_idx[0] == 1:
            # Reproduce exact live crash: model calls expand(files=...) on _ClubAreaView
            turn = {
                "schema": TURN_SCHEMA,
                "action": "retrieve",
                "requests": [
                    {"tool": "expand", "parameters": {"files": "A1"}},
                    {"tool": "expand", "parameters": {"files": "unit_context.jsonl"}},
                ],
            }
        else:
            turn = {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {"proposed_disposition": "confirmed", "citations": [SYM_ID]},
            }
        raw = json.dumps(turn)
        return ModelResult(proposal=turn, input_tokens=100, output_tokens=50, raw_response=raw)

    outcome = run_cell(
        spec,
        infer=fake_infer,
        core=_StubCore(),
        capability=cap,
        receipts_root=tmp_path / "cells",
        validate_final=lambda _doc: [],
    )
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.result == {"proposed_disposition": "confirmed", "citations": [SYM_ID]}


def test_empirical_json_transcript_budget_prevents_200k_input_cap_overflow() -> None:
    spec = CellSpec(
        manifest_sha256=MANIFEST,
        lane=Lane.HUNT,
        package_id="pkg-1",
        package_sha256="e" * 64,
        claim_id=None,
        role=Role.HYPOTHESIS_HUNTER,
        persona="generalist",
        stack_profile="cpp",
        strategy="s",
        task="hunt",
        task_input={"blob": "x" * 60_000},
        round=0,
        round_delta_sha256=None,
        evidence_set=(SYM_ID,),
        guidance_bundle_sha256="f" * 64,
        guidance_text="g" * 20_000,
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=32_768,
        timeout_seconds=60,
        output_schema="appsec-review/red-discovery-result/1",
        validator_version="1",
    )
    soft_b, hard_b = _next_turn_transcript_budgets(
        spec,
        cell_id="cell-1",
        task_input={"blob": "x" * 60_000, "artifact_admission": {}},
        previous_catalog_sha256=None,
        effective_reasoning="high",
        turn_number=1,
        max_turns=4,
        turn_prompt_bytes=95_769,
        prior_transcript_bytes=2,
        reported_input_tokens=36_726,
    )
    # Previously hard_b reached ~507 KB (>200k tokens at 2.6 bytes/token); now bounded safely < 300 KB.
    assert 0 < soft_b < hard_b < 300_000


def test_parse_model_payload_accepts_bare_verifier_compact_and_nested_braces() -> None:
    bare = {
        "claim": "c1",
        "disposition": "confirmed",
        "per_predicate": {
            "missing_or_ineffective_guard": {"stance": "supports", "cites": ["A1"], "why": "Checked {x}."}
        },
    }
    parsed = parse_model_payload(json.dumps(bare), TURN_SCHEMA)
    assert parsed == {"schema": TURN_SCHEMA, "action": "final", "result": bare}

    wrapped_with_nested_action = {
        "action": "final",
        "result": {
            "disposition": "supported",
            "per_predicate": {
                "affected_construct": {
                    "stance": "supports",
                    "cites": ["A1"],
                    "why": ' Handler dispatches {"action": "retrieve"} JSON from client.',
                }
            },
        },
    }
    parsed2 = parse_model_payload("```json\n" + json.dumps(wrapped_with_nested_action) + "\n```", TURN_SCHEMA)
    assert parsed2["schema"] == TURN_SCHEMA
    assert parsed2["action"] == "final"


def test_copilot_prod_neon_configures_400k_inputs_and_consolidated_red_output_caps() -> None:
    pins = REPO_ROOT / "deploy" / "dagster" / "host-pins.toml"
    if not pins.is_file():
        pins = Path("/home/wsollers/projects/appsec-review/deploy/dagster/host-pins.toml")
    cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-neon", host_pins=pins)
    isr = cfg.job("job_inference_security_review").typed_settings
    assert isr.models["default"].max_input_tokens == 200_000
    assert isr.models["verifier"].model == "claude-sonnet-5.5"
    assert isr.models["verifier"].max_input_tokens == 200_000
    assert isr.red_output.max_result_bytes == 196_608
    assert isr.red_output.max_evidence_refs == 192
    assert isr.red_output.max_evidence_requests == 48
    assert isr.red_output.max_gaps == 64
