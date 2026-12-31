"""Focused unit regressions for Wave-2 Stream 4 cell transcript budgets, specialist-first
fair-share batch scheduling, citation-identity seeding/harvesting, all-role receipt reuse
across subprocess retries, and timeout/content_filter/model_token_cap parity."""
from __future__ import annotations

import json
from pathlib import Path
import tomllib
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import load_config, profile_override_keys
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.inference.errors import ExecutionLimit, ModelTimeout, ProviderError
from appsec_review.review import hunter_activity
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import (
    DEFAULT_LARGE_CONTEXT_TRANSCRIPT_BYTES,
    GREEDY_TOOL_MAX_RESPONSE_BYTES,
    TURN_SCHEMA,
    CellOutcome,
    CellSpec,
    _citation_errors,
    _next_turn_transcript_budgets,
    cell_fingerprint,
    effective_max_transcript_bytes,
    reuse_or_run,
    run_cell,
)
from appsec_review.review.compact import expand_blue
from appsec_review.review.models import CellStatus, GapClass, IntegrityError, Lane, Role
from appsec_review.review.package_view import PackageView
from appsec_review.review.result_cache import find_reusable_receipt, receipt_matches_cell
from appsec_review.storage import file_sha256

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "1" * 64
LEAD_OBS = "asr:tool_observation:" + ("a" * 64)
PRIMARY_SYM = "asr:symbol:" + ("b" * 64)
SLICE_SYM = "asr:symbol:" + ("c" * 64)
FOLDED_SYM = "asr:symbol:" + ("d" * 64)
HANDOFF_SYM = "asr:symbol:" + ("e" * 64)
SCOPED_SPAN = "asr:source_span:" + ("f" * 64)
UNSEEN_1 = "asr:symbol:" + ("1" * 63 + "1")
UNSEEN_2 = "asr:symbol:" + ("1" * 63 + "2")
UNSEEN_3 = "asr:symbol:" + ("1" * 63 + "3")
UNSEEN_4 = "asr:symbol:" + ("1" * 63 + "4")
UNSEEN_5 = "asr:symbol:" + ("1" * 63 + "5")
UNSEEN_6 = "asr:symbol:" + ("1" * 63 + "6")
OWASP_ID = "asr:control_gap:" + ("2" * 64)
SCA_ID = "asr:component_finding:" + ("3" * 64)
CPG_ID = "asr:ast_node:" + ("4" * 64)
BUILD_ID = "asr:build_flag:" + ("5" * 64)
HOP_ID = "asr:symbol:" + ("6" * 64)
UNIT_CTX_ID = "asr:security_tag:" + ("7" * 64)
OUTSIDE_SNIPPET_ID = "asr:symbol:" + ("8" * 64)


def _spec(**overrides: Any) -> CellSpec:
    values: dict[str, Any] = dict(
        manifest_sha256=MANIFEST,
        lane=Lane.LEAD,
        package_id="pkg-w2-s4",
        package_sha256="9" * 64,
        claim_id="claim-" + ("0" * 64),
        role=Role.HYPOTHESIS_HUNTER,
        persona="native_memory_safety",
        stack_profile="cpp_native_service",
        strategy="sink_up",
        task="hunt/sink_up",
        task_input={"lead": LEAD_OBS},
        round=0,
        round_delta_sha256=None,
        evidence_set=(LEAD_OBS, PRIMARY_SYM),
        guidance_bundle_sha256="7" * 64,
        guidance_text="Bounded review governing rules.",
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=32_768,
        timeout_seconds=120,
        output_schema="appsec-review/red-discovery-result/1",
        validator_version="w2-s4/1",
    )
    values.update(overrides)
    return CellSpec(**values)


def _cap(**overrides: Any) -> CellCapability:
    values: dict[str, Any] = dict(
        run_id="2026-12-17-0002",
        manifest_sha256=MANIFEST,
        package_id="pkg-w2-s4",
        package_sha256="9" * 64,
        role=Role.HYPOTHESIS_HUNTER,
        round=0,
        tools=(
            "expand",
            "find",
            "search",
            "read_excerpt",
            "query_owasp_gaps",
            "query_sca_reachability",
            "query_cpg_slice",
            "query_build_security",
            "query_call_paths",
        ),
        indexes=(
            "source",
            "analysis",
            "precomputed",
            "components",
            "observations",
            "inventory",
            "build_security",
        ),
        entities=(LEAD_OBS, PRIMARY_SYM, SCOPED_SPAN, OWASP_ID, SCA_ID, CPG_ID, BUILD_ID),
        entity_prefixes=(),
        graph_scopes=(),
        max_queries=24,
        max_turns=4,
        page_size=25,
        max_depth=4,
        max_result_bytes=None,
    )
    values.update(overrides)
    return CellCapability.issue(**values)


class _MixedBatchCore:
    manifest_sha256 = MANIFEST

    def __init__(self) -> None:
        self.call_order: list[str] = []
        self._shard_gaps = [f"shard-gap-{i:02d}: " + ("G" * 160) for i in range(20)]

    def _env(
        self,
        tool: str,
        results: list[dict[str, Any]],
        *,
        status: str = "ok",
        truncated: bool = False,
    ) -> dict[str, Any]:
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": tool,
            "status": status,
            "run_id": "2026-12-17-0002",
            "index_manifest": {"schema": "x", "sha256": MANIFEST, "content_sha256": "2" * 64},
            "indexes": [],
            "results": results,
            "pagination": {"next_cursor": "cursor-next" if truncated else None},
            "coverage_gaps": list(self._shard_gaps),
            "truncated": truncated,
            "duration_ms": 2,
        }

    def find(self, **parameters: Any) -> dict[str, Any]:
        self.call_order.append("find")
        if parameters.get("kind") == "binary_function":
            return self._env(
                "find",
                [
                    {
                        "identity": PRIMARY_SYM,
                        "kind": "binary_function",
                        "index": "source",
                        "shard_id": "default",
                        "name": "parse_packet",
                        "location": {"path": "src/request.cpp", "start_line": 10, "end_line": 90},
                        "payload": {"decompiled_pseudo_c": "char buf[64]; " * 11_000},
                    }
                ],
                truncated=True,
            )
        rows = [
            {
                "identity": PRIMARY_SYM if idx == 0 else SCOPED_SPAN,
                "kind": "source_span",
                "index": "source",
                "shard_id": "default",
                "name": f"fn_{idx}",
                "location": {"path": "src/request.cpp", "start_line": idx + 1, "end_line": idx + 10},
                "payload": {"detail": "D" * 6_000},
            }
            for idx in range(25)
        ]
        return self._env("find", rows, truncated=True)

    def search(self, **parameters: Any) -> dict[str, Any]:
        del parameters
        self.call_order.append("search")
        rows = [
            {
                "identity": SCOPED_SPAN,
                "kind": "source_span",
                "index": "source",
                "shard_id": "default",
                "location": {"path": "src/request.cpp", "start_line": 1, "end_line": 20},
                "payload": {"snippet_summary": "S" * 5_500},
            }
            for _ in range(25)
        ]
        return self._env("search", rows, truncated=True)

    def query_call_paths(self, **parameters: Any) -> dict[str, Any]:
        self.call_order.append("query_call_paths")
        if parameters.get("source") == "slow_entry":
            return self._env("query_call_paths", [], status="timeout", truncated=True)
        return self._env(
            "query_call_paths",
            [{"record_type": "cpg_path", "hops": [{"path": "src/request.cpp", "line": 14, "logical_id": HOP_ID}]}],
        )

    def query_owasp_gaps(self, **parameters: Any) -> dict[str, Any]:
        del parameters
        self.call_order.append("query_owasp_gaps")
        return self._env(
            "query_owasp_gaps",
            [
                {
                    "identity": OWASP_ID,
                    "kind": "control_gap",
                    "index": "precomputed",
                    "location": {"path": "src/request.cpp", "start_line": 10, "end_line": 20},
                    "payload": {"control": "V5.1", "summary": "Missing input validation"},
                }
            ],
        )

    def query_sca_reachability(self, **parameters: Any) -> dict[str, Any]:
        del parameters
        self.call_order.append("query_sca_reachability")
        return self._env(
            "query_sca_reachability",
            [{"identity": SCA_ID, "kind": "component_finding", "index": "precomputed", "payload": {"reachable": True}}],
        )

    def query_cpg_slice(self, **parameters: Any) -> dict[str, Any]:
        del parameters
        self.call_order.append("query_cpg_slice")
        return self._env(
            "query_cpg_slice",
            [{"record_type": "cpg_node", "path": "src/request.cpp", "logical_id": CPG_ID, "source_identity": PRIMARY_SYM}],
        )

    def query_build_security(self, **parameters: Any) -> dict[str, Any]:
        del parameters
        self.call_order.append("query_build_security")
        return self._env(
            "query_build_security",
            [{"identity": BUILD_ID, "kind": "build_flag", "index": "build_security", "payload": {"fortify": False}}],
        )


def test_transcript_budget_right_sizes_to_256kib_for_large_context_and_profile_loads() -> None:
    assert effective_max_transcript_bytes(200_000) == DEFAULT_LARGE_CONTEXT_TRANSCRIPT_BYTES == 256 * 1024
    assert effective_max_transcript_bytes(128_000) == 256 * 1024
    assert effective_max_transcript_bytes(64_000) is None
    assert effective_max_transcript_bytes(200_000, max_transcript_bytes=16_384) == 16_384

    large_spec = _spec(
        max_input_tokens=200_000,
        task_input={"blob": "x" * 50_000},
        guidance_text="g" * 20_000,
    )
    soft_200k, hard_200k = _next_turn_transcript_budgets(
        large_spec,
        cell_id="cell-200k",
        task_input={"blob": "x" * 50_000, "artifact_admission": {}},
        previous_catalog_sha256=None,
        effective_reasoning="high",
        turn_number=1,
        max_turns=4,
        turn_prompt_bytes=75_235,
        prior_transcript_bytes=2,
        reported_input_tokens=41_794,
    )
    assert soft_200k >= 250_000
    assert soft_200k < hard_200k < 300_000

    soft_small, hard_small = _next_turn_transcript_budgets(
        large_spec,
        cell_id="cell-override",
        task_input={"blob": "x" * 50_000, "artifact_admission": {}},
        previous_catalog_sha256=None,
        effective_reasoning="high",
        turn_number=1,
        max_turns=4,
        turn_prompt_bytes=75_235,
        prior_transcript_bytes=2,
        reported_input_tokens=41_794,
        max_transcript_bytes=16_384,
    )
    assert soft_small <= 16_384
    assert hard_small <= int(16_384 * 1.10)

    raw_profile = tomllib.loads((REPO_ROOT / "profiles" / "copilot-prod-neon-hydrogen.toml").read_text(encoding="utf-8"))
    override_keys = set(profile_override_keys(raw_profile))
    assert "jobs.job_inference_security_review.settings.budgets.page_size" in override_keys
    assert "jobs.job_independent_review_club.settings.budgets.max_result_bytes" in override_keys
    cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-neon-hydrogen", overlay="")
    isr = cfg.job("job_inference_security_review").typed_settings
    club = cfg.job("job_independent_review_club").typed_settings
    assert isr.budgets.page_size == 25
    assert isr.models["fallback"].model == "gemini-4-hydrogen"
    assert club.budgets.page_size == 25
    assert club.budgets.max_result_bytes == 24_576


def test_greedy_per_call_cap_coverage_gaps_dedup_and_specialist_first_fair_scheduling(tmp_path: Path) -> None:
    view = PackageView(
        document={},
        labels={"L1": LEAD_OBS, "S1": PRIMARY_SYM},
        files={},
        locator_paths=frozenset({"src/request.cpp"}),
        lead_refs=(LEAD_OBS,),
        packaged_refs=frozenset({LEAD_OBS, PRIMARY_SYM}),
    )
    spec = _spec(role=Role.HYPOTHESIS_HUNTER, view=view)
    cap = _cap(role=Role.HYPOTHESIS_HUNTER)
    core = _MixedBatchCore()

    batch_requests = [
        {"tool": "expand", "parameters": {"label": "S1"}},
        {"tool": "find", "parameters": {"kind": "binary_function"}},
        {"tool": "search", "parameters": {"query": "buf"}},
        {"tool": "find", "parameters": {"locator": {"path": "src/request.cpp", "line": 2}}},
        {"tool": "search", "parameters": {"query": "packet"}},
        {"tool": "query_call_paths", "parameters": {"source": "slow_entry"}},
        {"tool": "query_owasp_gaps", "parameters": {}},
        {"tool": "query_sca_reachability", "parameters": {}},
        {"tool": "query_cpg_slice", "parameters": {"function_name": "parse_packet"}},
        {"tool": "query_build_security", "parameters": {}},
    ]

    seen_requests: list[ReviewModelRequest] = []

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_requests.append(req)
        if not req.transcript:
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "retrieve", "requests": batch_requests},
                input_tokens=30_000,
                output_tokens=200,
            )
        final_doc = {
            "schema": "appsec-review/red-discovery-result/1",
            "package": {"basis_sha256": MANIFEST},
            "role": "hypothesis_hunter",
            "round_id": "0",
            "result_status": "completed",
            "lead_accounting": [],
            "proposals": [{"local_id": "p1", "entities": [OWASP_ID, SCA_ID, CPG_ID, BUILD_ID]}],
            "proof_obligations": [],
            "taint_paths": [],
            "chain_seeds": [],
            "evidence_refs": [{"entity_id": eid} for eid in (OWASP_ID, SCA_ID, CPG_ID, BUILD_ID)],
            "evidence_requests": [],
            "gaps": [],
        }
        return ModelResult(
            {"schema": TURN_SCHEMA, "action": "final", "result": final_doc},
            input_tokens=36_000,
            output_tokens=180,
        )

    outcome = run_cell(
        spec,
        infer=infer,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "cells",
        validate_final=lambda _doc: [],
        max_transcript_bytes=52 * 1024,
    )
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert core.call_order[:5] == [
        "query_call_paths",
        "query_owasp_gaps",
        "query_sca_reachability",
        "query_cpg_slice",
        "query_build_security",
    ]

    app_turn = seen_requests[1].transcript[-1]
    responses = app_turn["responses"]
    assert len(responses) == len(batch_requests)
    assert [r["index"] for r in responses] == list(range(len(batch_requests)))

    assert [responses[spec_idx]["status"] for spec_idx in (5, 6, 7, 8, 9)] == ["timeout", "ok", "ok", "ok", "ok"]

    executed_greedy = [responses[i] for i in range(5) if responses[i]["status"] == "ok"]
    skipped_greedy = [responses[i] for i in range(5) if responses[i]["status"] == "skipped"]
    assert executed_greedy and skipped_greedy
    for greedy_resp in executed_greedy:
        encoded = json.dumps(greedy_resp, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")
        assert len(encoded) <= GREEDY_TOOL_MAX_RESPONSE_BYTES + 256
        assert len(greedy_resp["results"]) >= 1
        assert greedy_resp["results"][0]["identity"] in {PRIMARY_SYM, SCOPED_SPAN}

    non_empty_gap_calls = [r for r in responses if r.get("coverage_gaps")]
    assert len(non_empty_gap_calls) == 1
    assert len(non_empty_gap_calls[0]["coverage_gaps"]) <= 6
    later_ok_calls = [r for r in responses if r["status"] == "ok" and r is not non_empty_gap_calls[0]]
    assert all(r["coverage_gaps"] == [] and r["gaps_truncated"] is True for r in later_ok_calls)

    receipt_path = outcome.receipt_paths[-1]
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    events = hunter_activity.attempt_events(
        receipt, {"path": receipt_path.name, "sha256": file_sha256(receipt_path)}
    )
    returned_events = [e for e in events if e["event"] == "requested_returned"]
    assert [e["index"] for e in returned_events] == list(range(len(batch_requests)))


def test_citable_package_seeds_task_input_and_view_labels_harvests_envelopes_and_formats_paths(
    tmp_path: Path,
) -> None:
    view = PackageView(
        document={},
        labels={"L1": LEAD_OBS, "S1": PRIMARY_SYM, "S2": SLICE_SYM, "A1": FOLDED_SYM},
        files={"unit_context.jsonl": ({"ref": UNIT_CTX_ID, "kind": "security_tag"},)},
        locator_paths=frozenset({"src/request.cpp"}),
        lead_refs=(LEAD_OBS,),
        packaged_refs=frozenset({LEAD_OBS, PRIMARY_SYM}),
    )
    claim_id = "claim-" + ("9" * 64)
    blue_spec = _spec(
        role=Role.BLUE_TEAM_REFUTER,
        claim_id=claim_id,
        strategy=None,
        task="blue_control",
        evidence_set=(LEAD_OBS, PRIMARY_SYM),
        view=view,
        task_input={
            "package": {
                "source": [
                    {"label": "S1", "role": "primary", "text": f"// {OUTSIDE_SNIPPET_ID}"},
                    {"label": "S2", "role": "slice", "path": "src/request.cpp"},
                ]
            },
            "claim": {
                "claim_id": claim_id,
                "affected_entities": ["A1", HANDOFF_SYM],
            },
            "untrusted_freeform": OUTSIDE_SNIPPET_ID,
        },
        output_schema="appsec-review/blue-result/1",
        validator_version="blue/1",
        expand=lambda compact, labels: expand_blue(
            compact,
            labels,
            claim_id=claim_id,
            task="blue_control",
            schema_errors=lambda _name, _doc: [],
        ),
    )
    blue_cap = _cap(
        role=Role.BLUE_TEAM_REFUTER,
        entities=(LEAD_OBS, PRIMARY_SYM),
    )
    core = _MixedBatchCore()

    turns = [
        {
            "action": "retrieve",
            "requests": [
                {"tool": "expand", "parameters": {"files": "unit_context.jsonl"}},
                {"tool": "query_call_paths", "parameters": {"source": "entry_fn"}},
            ],
        },
        {
            "action": "final",
            "result": {
                "predicate": "missing_or_ineffective_guard",
                "stance": "supports",
                "cites": ["S2", "A1", HANDOFF_SYM, UNIT_CTX_ID, HOP_ID],
                "why": "Slice S2, folded A1, handoff symbol, unit_context tag, and call-path hop all resolve.",
            },
        },
    ]
    outcome = run_cell(
        blue_spec,
        infer=lambda req, *, timeout_seconds: ModelResult(
            {"schema": req.schema, **turns.pop(0)}, input_tokens=500, output_tokens=80
        ),
        core=core,
        capability=blue_cap,
        receipts_root=tmp_path / "blue-ok",
        validate_final=lambda _doc: [],
    )
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.result is not None
    cited_ids = set(outcome.result["citations"]["missing_or_ineffective_guard"])
    assert cited_ids == {SLICE_SYM, FOLDED_SYM, HANDOFF_SYM, UNIT_CTX_ID, HOP_ID}

    blind_cap = _cap(
        role=Role.INDEPENDENT_VERIFIER,
        tools=("expand", "find", "search", "read_excerpt"),
        indexes=("source", "analysis"),
        entities=(PRIMARY_SYM,),
        scanner_blind=True,
    )
    blind_spec = _spec(
        role=Role.INDEPENDENT_VERIFIER,
        evidence_set=(PRIMARY_SYM,),
        task_input={
            "claim": {"affected_entities": [LEAD_OBS, PRIMARY_SYM]},
            "package": {"source": [{"text": OUTSIDE_SNIPPET_ID}]},
        },
        output_schema="appsec-review/verifier-result/1",
    )
    bad_final = {
        "proposed_disposition": "confirmed",
        "citations": {
            "missing_or_ineffective_guard": [PRIMARY_SYM, LEAD_OBS, OUTSIDE_SNIPPET_ID],
        },
        "evidence_requests": [
            {"anchors": [UNSEEN_1, UNSEEN_2, UNSEEN_3, UNSEEN_4]},
        ],
    }
    bad_outcome = run_cell(
        blind_spec,
        infer=lambda req, *, timeout_seconds: ModelResult(
            {"schema": req.schema, "action": "final", "result": bad_final},
            input_tokens=300,
            output_tokens=60,
        ),
        core=core,
        capability=blind_cap,
        receipts_root=tmp_path / "blind-reject",
        validate_final=lambda _doc: [],
    )
    assert bad_outcome.record.status is CellStatus.INVALID
    receipt = json.loads(bad_outcome.receipt_paths[-1].read_text(encoding="utf-8"))
    [err_msg] = receipt["repair_errors"]
    assert err_msg.startswith("cites 6 identities not returned in this cell's transcript or package: ")
    assert "(+1 more unseen identities)" in err_msg
    assert f"{UNSEEN_1} at $.evidence_requests[0].anchors[0]" in err_msg
    assert "$.citations.missing_or_ineffective_guard" in err_msg

    errs = _citation_errors(
        {
            "citations": {"p": [UNSEEN_1, UNSEEN_2]},
            "proposed_relations": [{"entity_id": UNSEEN_1}, {"entity_id": UNSEEN_3}],
            "extra": [UNSEEN_4, UNSEEN_5, UNSEEN_6],
        },
        citable=set(),
    )
    assert len(errs) == 1
    assert f"{UNSEEN_1} at $.citations.p[0], $.proposed_relations[0].entity_id" in errs[0]
    assert UNSEEN_6 not in errs[0]
    assert "(+1 more unseen identities)" in errs[0]


@pytest.mark.parametrize(
    ("role", "claim_id"),
    [
        (Role.RED_TEAM_ANALYST, None),
        (Role.HYPOTHESIS_HUNTER, None),
        (Role.BLUE_TEAM_REFUTER, "claim-" + ("1" * 64)),
        (Role.INDEPENDENT_VERIFIER, "claim-" + ("2" * 64)),
        (Role.ADJUDICATION_JUDGE, "claim-" + ("3" * 64)),
        (Role.CLUB_BLUE_CHALLENGER, "prop-0"),
    ],
    ids=["red", "hunter", "blue", "verifier", "judge", "club_blue"],
)
def test_run_cell_and_result_cache_reuse_succeeded_receipts_across_subprocess_retries_for_all_roles(
    tmp_path: Path,
    role: Role,
    claim_id: str | None,
) -> None:
    role_spec = _spec(
        role=role,
        claim_id=claim_id,
        task=f"task/{role.value}",
        task_input={"claim": {"entities": [HANDOFF_SYM]}},
    )
    role_cap = _cap(role=role)
    core = _MixedBatchCore()
    receipts_root = tmp_path / "cells"

    first = run_cell(
        role_spec,
        infer=lambda req, *, timeout_seconds: ModelResult(
            {"schema": req.schema, "action": "final", "result": {"ok": True, "cites": [HANDOFF_SYM, PRIMARY_SYM]}},
            input_tokens=200,
            output_tokens=40,
        ),
        core=core,
        capability=role_cap,
        receipts_root=receipts_root,
        validate_final=lambda doc: [] if doc.get("ok") is True else ["not ok"],
    )
    assert first.record.status is CellStatus.SUCCEEDED
    assert first.reused is False

    cell_id = cell_fingerprint(role_spec, role_cap)
    (receipts_root / cell_id / ".reservation-2").mkdir()

    reused_direct: CellOutcome = run_cell(
        role_spec,
        infer=lambda *_a, **_kw: pytest.fail("subprocess retry must reuse valid SUCCEEDED receipt"),
        core=core,
        capability=role_cap,
        receipts_root=receipts_root,
        validate_final=lambda doc: [] if doc.get("ok") is True else ["not ok"],
        launch_allowed=lambda: False,
    )
    assert reused_direct.reused is True
    assert reused_direct.reuse_source == "receipt"
    assert reused_direct.result == first.result
    assert reused_direct.counts["attempts"] == 0

    reused_via_helper = reuse_or_run(
        role_spec,
        infer=lambda *_a, **_kw: pytest.fail("reuse_or_run must reuse valid SUCCEEDED receipt"),
        core=core,
        capability=role_cap,
        receipts_root=receipts_root,
        validate_final=lambda doc: [] if doc.get("ok") is True else ["not ok"],
    )
    assert reused_via_helper.reused is True
    assert reused_via_helper.reuse_source == "receipt"

    loaded_doc = json.loads(first.receipt_paths[0].read_text(encoding="utf-8"))
    assert receipt_matches_cell(loaded_doc, role_spec, role_cap, cell_id=cell_id) is True
    assert receipt_matches_cell(
        {**loaded_doc, "capability_sha256": "0" * 64}, role_spec, role_cap, cell_id=cell_id
    ) is False
    assert receipt_matches_cell(
        {**loaded_doc, "guidance_bundle_sha256": "0" * 64}, role_spec, role_cap, cell_id=cell_id
    ) is False

    first.receipt_paths[0].write_text(
        json.dumps({**loaded_doc, "result": {"ok": False}}),
        encoding="utf-8",
    )
    with pytest.raises(IntegrityError, match="hash mismatch"):
        find_reusable_receipt(
            receipts_root / cell_id,
            role_spec,
            role_cap,
            cell_id=cell_id,
            citable_package={PRIMARY_SYM, HANDOFF_SYM},
            validate_final=lambda _doc: [],
        )


def test_timeout_stepdown_ladder_content_filter_fallback_and_distinct_model_token_cap_status(
    tmp_path: Path,
) -> None:
    core = SimpleNamespace(manifest_sha256=MANIFEST)
    cap = _cap(tools=("search",), indexes=("source",), entities=(PRIMARY_SYM,))

    tok_calls = 0

    def token_cap_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del req, timeout_seconds
        nonlocal tok_calls
        tok_calls += 1
        raise ExecutionLimit("model_token_cap")

    tok_out = run_cell(
        _spec(evidence_set=(PRIMARY_SYM,), task_input={"claim": {"entities": [PRIMARY_SYM]}}),
        infer=token_cap_infer,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "tok-cap",
        validate_final=lambda _doc: [],
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        sleep=lambda _s: None,
    )
    assert tok_calls == 1
    assert tok_out.record.status is CellStatus.FAILED
    assert [(g.gap_class, g.reason) for g in tok_out.gaps] == [
        (GapClass.BUDGET_GAP, "cell_budget_exceeded:model_token_cap")
    ]
    tok_receipt = json.loads(tok_out.receipt_paths[0].read_text(encoding="utf-8"))
    assert tok_receipt["status"] == "failed"
    assert tok_receipt["gap_class"] == "budget_gap"
    assert tok_receipt["failure_code"] == "model_token_cap"
    assert tok_receipt["turns"][0]["execution"]["failure_code"] == "model_token_cap"

    dl_out = run_cell(
        _spec(claim_id="claim-" + ("4" * 64), evidence_set=(PRIMARY_SYM,)),
        infer=lambda *_a, **_kw: (_ for _ in ()).throw(ExecutionLimit("execution_deadline")),
        core=core,
        capability=cap,
        receipts_root=tmp_path / "deadline",
        validate_final=lambda _doc: [],
        max_attempts=3,
        retry_on_timeout=True,
    )
    assert dl_out.record.status is CellStatus.TIMED_OUT
    assert dl_out.gaps[0].reason == "cell_budget_exceeded:cell_deadline"

    seen_pure: list[tuple[str, str]] = []

    def pure_stepdown_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_pure.append((req.model, req.reasoning))
        if len(seen_pure) < 3:
            raise ModelTimeout("deliberation timeout")
        return ModelResult({"schema": TURN_SCHEMA, "action": "final", "result": {"ok": True}}, 100, 20)

    pure_out = run_cell(
        _spec(model="gemini-4-hydrogen", reasoning="high", claim_id="claim-" + ("5" * 64), evidence_set=(PRIMARY_SYM,)),
        infer=pure_stepdown_infer,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "pure-ladder",
        validate_final=lambda _doc: [],
        max_attempts=3,
        retry_on_timeout=True,
        sleep=lambda _s: None,
    )
    assert pure_out.record.status is CellStatus.SUCCEEDED
    assert seen_pure == [
        ("gemini-4-hydrogen", "high"),
        ("gemini-4-hydrogen", "medium"),
        ("gemini-4-hydrogen", "low"),
    ]

    seen_cf: list[tuple[str, str]] = []

    def cf_then_timeout_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_cf.append((req.model, req.reasoning))
        if len(seen_cf) == 1:
            raise ProviderError("blocked by cyber filter", retryable=False, code="content_filter")
        if len(seen_cf) == 2:
            raise ModelTimeout("the first fallback model timed out")
        return ModelResult({"schema": TURN_SCHEMA, "action": "final", "result": {"ok": True}}, 120, 25)

    cf_out = run_cell(
        _spec(model="gemini-4-neon", reasoning="high", claim_id="claim-" + ("6" * 64), evidence_set=(PRIMARY_SYM,)),
        infer=cf_then_timeout_infer,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "cf-failover",
        validate_final=lambda _doc: [],
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        fallback_model="gemini-4-hydrogen",
        sleep=lambda _s: None,
    )
    assert cf_out.record.status is CellStatus.SUCCEEDED
    # A refused request goes through the fallback models within the same attempt; a timeout there means the next one.
    assert seen_cf == [
        ("gemini-4-neon", "high"),
        ("gemini-helium", "high"),
        ("gemini-4-hydrogen", "high"),
    ]
    receipt, = (json.loads(path.read_text(encoding="utf-8")) for path in cf_out.receipt_paths)
    assert receipt["effective_model"] == "gemini-4-hydrogen"
    assert cf_out.refusal_fallback["refused_models"] == ["gemini-4-neon"]
    assert cf_out.refusal_fallback["failed_models"] == [{"model": "gemini-helium", "reason": "timeout"}]
